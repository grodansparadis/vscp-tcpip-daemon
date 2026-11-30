// End-to-end TLS test using the VSCP remote TCP interface implementation.
//
// The daemon gets a self-signed certificate made for each run (for
// 127.0.0.1 and localhost, valid for a day), unless a certificate and key
// are given on the command line.

#include <vscpremotetcpif.h>
#include <sodium.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <utility>

namespace {

uint16_t freePort()
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        throw std::runtime_error("unable to allocate a TCP port");
    }
    socklen_t length = sizeof(address);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
        close(fd);
        throw std::runtime_error("unable to read the allocated TCP port");
    }
    close(fd);
    return ntohs(address.sin_port);
}

std::string passwordHash(const std::string& password)
{
    char hash[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(hash, password.c_str(), password.size(),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        throw std::runtime_error("unable to create password hash");
    }
    return hash;
}

/// A file written by OpenSSL with a FILE* (closed when it goes out of scope)
struct PemFile {
    explicit PemFile(const std::string& path) : file(std::fopen(path.c_str(), "w"))
    {
        if (!file) {
            throw std::runtime_error("unable to write " + path);
        }
    }
    ~PemFile() { std::fclose(file); }
    FILE* file;
};

/*!
  Make a self-signed certificate and its private key (EC P-256) for
  127.0.0.1 and localhost, valid for a day, as PEM files in folder.
  Returns the paths of the certificate and the key.
*/
std::pair<std::string, std::string> makeCertificate(const std::string& folder)
{
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_EC_gen("P-256"), EVP_PKEY_free);
    std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
    if (!key || !cert) {
        throw std::runtime_error("unable to create a test key or certificate");
    }

    X509_set_version(cert.get(), 2); // X.509 v3 (extensions)
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 24 * 60 * 60);
    X509_set_pubkey(cert.get(), key.get());

    X509_NAME* name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
    X509_set_issuer_name(cert.get(), name); // Self-signed

    X509V3_CTX context;
    X509V3_set_ctx_nodb(&context);
    X509V3_set_ctx(&context, cert.get(), cert.get(), nullptr, nullptr, 0);
    for (const auto& [nid, value] : { std::pair<int, const char*>{ NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost" },
                                      std::pair<int, const char*>{ NID_basic_constraints, "critical,CA:FALSE" },
                                      std::pair<int, const char*>{ NID_ext_key_usage, "serverAuth" } }) {
        X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, &context, nid, value);
        if (!extension || !X509_add_ext(cert.get(), extension, -1)) {
            X509_EXTENSION_free(extension);
            throw std::runtime_error("unable to add a certificate extension");
        }
        X509_EXTENSION_free(extension);
    }
    if (!X509_sign(cert.get(), key.get(), EVP_sha256())) {
        throw std::runtime_error("unable to sign the test certificate");
    }

    const std::string certificatePath = folder + "/server.crt";
    const std::string keyPath         = folder + "/server.key";
    {
        PemFile out(certificatePath);
        if (!PEM_write_X509(out.file, cert.get())) {
            throw std::runtime_error("unable to write the test certificate");
        }
    }
    {
        PemFile out(keyPath);
        if (!PEM_write_PrivateKey(out.file, key.get(), nullptr, nullptr, 0, nullptr, nullptr)) {
            throw std::runtime_error("unable to write the test key");
        }
    }
    return { certificatePath, keyPath };
}

/// A folder in /tmp, removed at the end unless VSCP_KEEP_TEMP is set
class TempFolder {
  public:
    explicit TempFolder(const char* prefix)
    {
        std::string folderTemplate = std::string("/tmp/") + prefix + "-XXXXXX";
        if (!mkdtemp(folderTemplate.data())) {
            throw std::runtime_error("mkdtemp failed");
        }
        m_path = folderTemplate;
    }
    ~TempFolder()
    {
        if (!std::getenv("VSCP_KEEP_TEMP")) {
            std::error_code ignored;
            std::filesystem::remove_all(m_path, ignored);
        }
    }
    const std::string& path() const { return m_path; }

  private:
    std::string m_path;
};

class Daemon {
  public:
    Daemon(const std::string& executable,
           const std::string& certificate,
           const std::string& key)
    {
        char folderTemplate[] = "/tmp/vscpd-tls-test-XXXXXX";
        if (!mkdtemp(folderTemplate)) {
            throw std::runtime_error("mkdtemp failed");
        }
        m_folder = folderTemplate;
        m_port = freePort();
        do {
            m_plainPort = freePort();
        } while (m_plainPort == m_port);
        m_password = "tls-test-password";

        std::ofstream config(m_folder + "/vscpd.json");
        config << "{\n"
               << "  \"logging\": {\"file-enable-log\": false,\n"
               << "              \"syslog-enable-log\": false,\n"
               << "              \"udp-enable-log\": false,\n"
               << "              \"console-enable-log\": true,\n"
               << "              \"console-log-level\": \"info\"},\n"
               << "  \"security\": {\"vscpkey\": "
               << "\"A4A86F7D7E119BA3F0CD06881E371B989B33B6D606A863B633EF529D64544F8E\"},\n"
               << "  \"tcpip\": {\n"
               << "    \"interface-address\": [\"tls://127.0.0.1:" << m_port
               << "\", \"tcp://127.0.0.1:" << m_plainPort << "\"],\n"
               << "    \"ssl-options\": {\"cafile\": \"\", \"certfile\": \""
               << certificate << "\", \"keyfile\": \"" << key
               << "\", \"name\": \"\"}\n"
               << "  },\n"
               << "  \"remoteuser\": [{\"username\": \"tlsuser\", \"password\": \""
               << passwordHash(m_password)
               << "\", \"privilege\": \"admin\", \"allowed_remotes\": \"\","
               << " \"allowed_events\": \"*:*\"}]\n"
               << "}\n";
        config.close();

        m_pid = fork();
        if (m_pid == 0) {
            FILE* log = freopen((m_folder + "/vscpd.log").c_str(), "w", stdout);
            if (!log) {
                _exit(125);
            }
            dup2(STDOUT_FILENO, STDERR_FILENO);
            if (chdir(m_folder.c_str()) != 0) {
                _exit(126);
            }
            std::string absoluteExecutable = std::filesystem::absolute(executable).string();
            execl(absoluteExecutable.c_str(), absoluteExecutable.c_str(), "-s", "-r",
                  m_folder.c_str(), "-c", (m_folder + "/vscpd.json").c_str(),
                  static_cast<char*>(nullptr));
            _exit(127);
        }
        if (m_pid < 0) {
            throw std::runtime_error("fork failed");
        }

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (std::chrono::steady_clock::now() < deadline) {
            int status = 0;
            if (waitpid(m_pid, &status, WNOHANG) == m_pid) {
                m_pid = -1;
                throw std::runtime_error("vscpd exited while starting");
            }
            VscpRemoteTcpIf probe;
            probe.setTLSOptions(false);
            if (probe.doCmdOpen("stcp://127.0.0.1:" + std::to_string(m_port),
                                "tlsuser", m_password) == VSCP_ERROR_SUCCESS) {
                probe.doCmdClose();
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        stop();
        throw std::runtime_error("vscpd did not start");
    }

    ~Daemon()
    {
        stop();
        if (!std::getenv("VSCP_KEEP_TEMP")) {
            std::error_code ignored;
            std::filesystem::remove_all(m_folder, ignored);
        }
    }

    uint16_t port() const { return m_port; }
    uint16_t plainPort() const { return m_plainPort; }
    const std::string& password() const { return m_password; }

    void stop()
    {
        if (m_pid <= 0) {
            return;
        }
        kill(m_pid, SIGTERM);
        int status = 0;
        for (int i = 0; i < 100 && waitpid(m_pid, &status, WNOHANG) == 0; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        if (waitpid(m_pid, &status, WNOHANG) == 0) {
            kill(m_pid, SIGKILL);
            waitpid(m_pid, &status, 0);
        }
        m_pid = -1;
    }

  private:
    std::string m_folder;
    std::string m_password;
    uint16_t m_port = 0;
    uint16_t m_plainPort = 0;
    pid_t m_pid = -1;
};

void checkTlsConnection(const Daemon& daemon, const std::string& certificate)
{
    VscpRemoteTcpIf client;
    client.setTLSOptions(false, certificate);
    if (client.doCmdOpen("127.0.0.1:" + std::to_string(daemon.port()),
                         "tlsuser", daemon.password()) != VSCP_ERROR_SUCCESS) {
        throw std::runtime_error("explicit TLS connection failed");
    }
    if (client.doCmdNOOP() != VSCP_ERROR_SUCCESS) {
        throw std::runtime_error("TLS NOOP failed");
    }
    uint8_t major = 0;
    uint8_t minor = 0;
    uint8_t patch = 0;
    if (client.doCmdVersion(&major, &minor, &patch) != VSCP_ERROR_SUCCESS) {
        throw std::runtime_error("TLS VERSION failed");
    }
    if (client.doCmdClose() != VSCP_ERROR_SUCCESS) {
        throw std::runtime_error("TLS close failed");
    }

    VscpRemoteTcpIf prefixed;
    prefixed.setTLSOptions(false, certificate);
    if (prefixed.doCmdOpen("stcp://127.0.0.1:" + std::to_string(daemon.port()),
                           "tlsuser", daemon.password()) != VSCP_ERROR_SUCCESS ||
        prefixed.doCmdNOOP() != VSCP_ERROR_SUCCESS) {
        throw std::runtime_error("stcp-prefixed TLS connection failed");
    }
    prefixed.doCmdClose();

    VscpRemoteTcpIf plain;
    plain.setConnectTimeout(2);
    if (plain.doCmdOpen("tcp://127.0.0.1:" + std::to_string(daemon.port()),
                        "tlsuser", daemon.password()) == VSCP_ERROR_SUCCESS) {
        plain.doCmdClose();
        throw std::runtime_error("plain connection unexpectedly succeeded");
    }

    VscpRemoteTcpIf plainListener;
    if (plainListener.doCmdOpen(
          "tcp://127.0.0.1:" + std::to_string(daemon.plainPort()),
          "tlsuser",
          daemon.password()) != VSCP_ERROR_SUCCESS ||
        plainListener.doCmdNOOP() != VSCP_ERROR_SUCCESS) {
        throw std::runtime_error("plain TCP listener failed");
    }
    plainListener.doCmdClose();
}

} // namespace

int main(int argc, char** argv)
{
    if ((argc != 2) && (argc != 4)) {
        std::cerr << "usage: " << argv[0] << " <vscpd> [<certificate> <private-key>]\n"
                  << "Without a certificate and key a self-signed one is made for the test.\n";
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    if (sodium_init() < 0) {
        std::cerr << "sodium_init failed\n";
        return 2;
    }
    try {
        const std::string executable = std::filesystem::absolute(argv[1]).string();
        TempFolder certFolder("vscpd-tls-test-cert");
        std::string certificate;
        std::string key;
        if (4 == argc) {
            certificate = std::filesystem::absolute(argv[2]).string();
            key         = std::filesystem::absolute(argv[3]).string();
        }
        else {
            std::tie(certificate, key) = makeCertificate(certFolder.path());
        }
        Daemon daemon(executable, certificate, key);
        checkTlsConnection(daemon, certificate);
        std::cout << "TLS remote TCP test passed\n";
        return 0;
    }
    catch (const std::exception& error) {
        std::cerr << "TLS remote TCP test failed: " << error.what() << "\n";
        return 1;
    }
}
