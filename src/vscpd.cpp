// vscpd.cpp : Defines the class behaviour for the application.
//
// This file is part of the VSCP (https://www.vscp.org)
//
// Copyright (C) 2000-2027 Ake Hedman, contributors, the VSCP project
// <info@vscp.org>
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 2 as
// published by the Free Software Foundation.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: GPL-2.0-only
//

// vscpd: the VSCP TCP/IP daemon. main() reads the command line, forks into
// the background (unless -s), writes the pid file, sets up the signals and
// runs the control object. On Windows it can run as a service.
//
// Signals: SIGINT, SIGTERM, SIGQUIT, SIGABRT, SIGHUP and SIGUSR1 (sent by
// the SHUTDOWN command) stop the daemon; SIGUSR2 (sent by the RESTART
// command) stops it and starts it again with the same arguments; SIGPIPE is
// ignored.
//

#ifdef WIN32
// For getopt
#define __GNU_LIBRARY__
#include <pch.h>
#endif

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#ifdef WIN32
#include <direct.h>
#endif

#ifndef WIN32
#ifdef __linux__
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/sockios.h>
#include <sys/prctl.h>
#endif
#include <net/if.h>
#include <net/if_arp.h>
#include <netdb.h>
#include <sys/ioctl.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#else

#endif


#include "canal-macro.h"
#include "vscpd.h"
#include "controlobject.h"
#include <crc.h>
#include <version.h>
#include <vscphelper.h>

#include <deque>
#include <mutex>
#include <string>
#include <vector>

#include <spdlog/async.h>
#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>

// #define DEBUG

// Globals for the daemon

// Set by the signal handlers: 1 when the daemon is asked to stop for good
volatile sig_atomic_t gbStopDaemon = 0;

// Set by the restart signal (SIGUSR2, sent by the RESTART command): after an
// orderly shutdown main() starts the daemon again with the same arguments
static volatile sig_atomic_t gbRestartDaemon = 0;
bool gbDontRunAsDaemon = false;

// Statistics collectors given with -u (host:port)
static std::vector<std::string> gStatsTargets;

// The default random encryption key
uint8_t __vscp_key[32] = { 0x2d, 0xbb, 0x07, 0x9a, 0x38, 0x98, 0x5a, 0xf0, 0x0e, 0xbe, 0xef,
                           0xe2, 0x2f, 0x9f, 0xfa, 0x0e, 0x7f, 0x72, 0xdf, 0x06, 0xeb, 0xe4,
                           0x45, 0x63, 0xed, 0xf4, 0xa1, 0x07, 0x3c, 0xab, 0xc7, 0xd4 };

// Control object
CControlObject *gpobj;

#ifndef WIN32
// The pid file, written when the daemon forks into the background
static const char *const PID_FILE = "/var/run/vscpd.pid";
// True once this process wrote the pid file. Only then is it removed: a
// failed start must not remove the file of a vscpd that is running.
static bool gbPidFileWritten = false;

// Remove the pid file if this process wrote it
static void
removePidFile(void)
{
  if (gbPidFileWritten) {
    unlink(PID_FILE);
    gbPidFileWritten = false;
  }
}
#endif

#ifdef WIN32
static char serviceName[] = "tcpip-vscpd";
static SERVICE_STATUS_HANDLE serviceStatusHandle = nullptr;
static SERVICE_STATUS serviceStatus{};
static std::mutex serviceMutex;
static bool serviceStopRequested = false;
static CControlObject* serviceControl = nullptr;
static int serviceArgc = 0;
static char** serviceArgv = nullptr;
static int serviceResult = EXIT_FAILURE;

// Windows service: report the service state to the service manager
static bool
reportServiceStatus(DWORD state, DWORD error = NO_ERROR)
{
  serviceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  serviceStatus.dwCurrentState = state;
  serviceStatus.dwControlsAccepted = state == SERVICE_RUNNING ?
    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
  serviceStatus.dwWin32ExitCode = error;
  serviceStatus.dwWaitHint =
    state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING ? 30000 : 0;
  serviceStatus.dwCheckPoint = serviceStatus.dwWaitHint ? serviceStatus.dwCheckPoint + 1 : 0;
  if (!SetServiceStatus(serviceStatusHandle, &serviceStatus)) {
    spdlog::error("SetServiceStatus failed: {}", GetLastError());
    return false;
  }
  return true;
}

// Windows service: stop and shutdown requests stop the daemon
static DWORD WINAPI
serviceHandler(DWORD control, DWORD, LPVOID, LPVOID)
{
  std::lock_guard<std::mutex> lock(serviceMutex);
  switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
      serviceStopRequested = true;
      if (serviceControl) serviceControl->m_bQuit = true;
      return reportServiceStatus(SERVICE_STOP_PENDING) ? NO_ERROR : GetLastError();
    case SERVICE_CONTROL_INTERROGATE:
      return reportServiceStatus(serviceStatus.dwCurrentState,
                                 serviceStatus.dwWin32ExitCode) ? NO_ERROR : GetLastError();
    default:
      return ERROR_CALL_NOT_IMPLEMENTED;
  }
}
#endif

// Forward declarations
void
copyleft(void);
void
help(char *szPrgname);

// Create all missing directories in path (mkdir -p equivalent)
static bool
createDirectoryRecursive(const std::string &path)
{
  std::string sub;
  size_t pos = 0;

  if (path.empty()) {
    return false;
  }

  while (pos != std::string::npos) {
    pos = path.find('/', pos + 1);
    sub = (pos == std::string::npos) ? path : path.substr(0, pos);
    if (sub.empty() || sub == "/") {
      continue;
    }
    struct stat st;
    if (0 != stat(sub.c_str(), &st)) {
#ifdef WIN32
      if (0 != _mkdir(sub.c_str()) && EEXIST != errno) {
#else
      if (0 != mkdir(sub.c_str(), 0755) && EEXIST != errno) {
#endif
        return false;
      }
    }
  }

  return true;
}

///////////////////////////////////////////////////////////////////////////////
// Signal handlers
//
// Only async-signal-safe work is done here: a fixed message is written with
// write(2) (fprintf and strerror are not safe in a signal handler and can
// deadlock if the signal arrives while another thread holds the stdio lock),
// and the quit flags are set. The main loop does the actual shutdown.
//

#ifndef WIN32
// Write a fixed message to stderr (async-signal-safe)
static void
signalMessage(const char *msg, size_t len)
{
  ssize_t rv = ::write(STDERR_FILENO, msg, len);
  (void) rv; // Nothing can be done about a failed write here
}
#endif

// SIGINT, SIGTERM, SIGQUIT, SIGABRT, SIGHUP, SIGUSR1: stop the daemon
void
_sighandlerStop(int /*sig*/)
{
#ifndef WIN32
  static const char msg[] = "vscpd: signal received, stopping.\n";
  signalMessage(msg, sizeof(msg) - 1);
#endif
  gbStopDaemon = 1;
  // The signal can arrive before the control object exists
  if (nullptr != gpobj) {
    gpobj->m_bQuit = true;
  }
}

// SIGUSR2 (the RESTART command): stop, then start again (see main)
void
_sighandlerRestart(int /*sig*/)
{
#ifndef WIN32
  static const char msg[] = "vscpd: signal received, restarting.\n";
  signalMessage(msg, sizeof(msg) - 1);
#endif
  gbStopDaemon    = 0;
  gbRestartDaemon = 1;
  if (nullptr != gpobj) {
    gpobj->m_bQuit = true;
  }
}

#ifndef WIN32
// Fork into the background and start a new session (not with -s); the
// standard streams go to /dev/null. sid receives the session id.
static bool
daemonize(pid_t *sid)
{
  pid_t pid;

  if (gbDontRunAsDaemon) {
    if (sid != NULL) {
      *sid = 0;
    }
    return true;
  }

  if (0 > (pid = fork())) {
    return false;
  }
  else if (0 != pid) {
    exit(0);
  }

  if (sid == NULL) {
    return false;
  }

  *sid = setsid();
  if (*sid < 0) {
    return false;
  }

  umask(077);

  close(STDIN_FILENO);
  close(STDOUT_FILENO);
  close(STDERR_FILENO);

  int devNull = open("/dev/null", O_RDWR);
  if (devNull >= 0) {
    dup2(devNull, STDIN_FILENO);
    dup2(devNull, STDOUT_FILENO);
    dup2(devNull, STDERR_FILENO);
    close(devNull);
  }

  return true;
}

// Write the process id to path
static bool
writePidFile(const char *path, pid_t sid)
{
  FILE *pFile = fopen(path, "w");
  if (NULL == pFile) {
    return false;
  }

  fprintf(pFile, "%u\n", static_cast<unsigned int>(sid));
  fclose(pFile);
  return true;
}

// Install the signal handlers (see the top of the file)
static void
setupSignalHandlers()
{
  struct sigaction my_action;
  memset(&my_action, 0, sizeof(my_action));
  // Block no other signals while a handler runs
  sigemptyset(&my_action.sa_mask);

  // Ignore SIGPIPE
  my_action.sa_handler = SIG_IGN;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGPIPE, &my_action, NULL);

  // Redirect SIGQUIT
  my_action.sa_handler = _sighandlerStop;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGQUIT, &my_action, NULL);

  // Redirect SIGABRT
  my_action.sa_handler = _sighandlerStop;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGABRT, &my_action, NULL);

  // Redirect SIGINT
  my_action.sa_handler = _sighandlerStop;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGINT, &my_action, NULL);

  // Redirect SIGTERM
  my_action.sa_handler = _sighandlerStop;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGTERM, &my_action, NULL);

  // Redirect SIGHUP
  my_action.sa_handler = _sighandlerStop;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGHUP, &my_action, NULL);

  // SIGUSR1: orderly stop. Sent by the SHUTDOWN command (text and binary
  // protocol). Without a handler the default action would kill the process
  // at once, skipping the cleanup.
  my_action.sa_handler = _sighandlerStop;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGUSR1, &my_action, NULL);

  // SIGUSR2: orderly stop followed by a restart. Sent by the RESTART command.
  my_action.sa_handler = _sighandlerRestart;
  my_action.sa_flags   = SA_RESTART;
  sigaction(SIGUSR2, &my_action, NULL);
}
#endif // !WIN32

/////////////////////////////////////////////////////////////////////////////
// The one and only app. object
//

// Run the daemon: parse the options (-s do not fork, -c configuration file,
// -r root folder, -k the 32 byte key in hex, -u host:port to send
// statistics to (repeatable), -d debug flags, -g license, -v version,
// -h help), fork, set up signals and run the control object until it
// stops. Returns the process exit code.
static int
runDaemon(int argc, char **argv)
{
  int opt = 0;
  std::string rootFolder; // Folder where VSCP files & folders will be located
  std::string strcfgfile; // Points to XML configuration file
#ifndef WIN32
  pid_t sid = 0;
#endif

#ifndef WIN32
  // Keep keys and passwords out of core dumps and away from ptrace.
  {
    struct rlimit rl = { 0, 0 };
    setrlimit(RLIMIT_CORE, &rl);
#ifdef __linux__
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
  }
#endif

  char *value = getenv("VSCP_ENABLE_UDP_DEBUG");
  if (value != NULL) {
    printf("VSCP_ENABLE_UDP_DEBUG = %s\n", value);
  }

  // Init pool
  spdlog::init_thread_pool(8192, 1);

  // Flush log every five seconds
  spdlog::flush_every(std::chrono::seconds(5));

  auto console = spdlog::stdout_color_mt("console");
  // Start out with level=info. Config may change this
  console->set_level(spdlog::level::trace);
  console->set_pattern("[vscpd: %c] [%^%l%$] %v");
  spdlog::set_default_logger(console);

  // Ignore return value from defunct processes id
#ifndef WIN32
  signal(SIGCHLD, SIG_IGN);
#endif
  crcInit();

#ifdef WIN32
  rootFolder = VSCPD_DEFAULT_ROOT_FOLDER;
  strcfgfile = VSCPD_DEFAULT_CONFIG_FILE;
#else
  rootFolder = VSCPD_DEFAULT_ROOT_FOLDER;
  strcfgfile = VSCPD_DEFAULT_CONFIG_FILE;
#endif
  

  gbStopDaemon = 0;

  while ((opt = getopt(argc, argv, "d:c:r:k:u:hgsv")) != -1) {
    switch (opt) {
      case 'u':
        // Send connection statistics to this collector (UDP)
        gStatsTargets.push_back(optarg);
        break;

      case 's':
        gbDontRunAsDaemon = true;
        console->info("I will ***NOT*** run as a daemon! (use ctrl+c to terminate)");
        break;

      case 'c':
        strcfgfile = optarg;
        break;

      case 'd': {
        console->info("Debug flags={}", optarg);
        break;
      }

      case 'r':
        rootFolder = optarg;
        console->info("Will use rootfolder = {}", rootFolder);
        break;

      case 'k':
        // Set system key
        vscp_hexStr2ByteArray(__vscp_key, 32, optarg);
        break;

      case 'g':
        copyleft();
        return EXIT_SUCCESS;

      case 'v':
        fprintf(stderr, "%s\n", VSCPD_DISPLAY_VERSION);
        return EXIT_SUCCESS;

      default:
      case 'h':
        help(argv[0]);
        return EXIT_FAILURE;
    }
  }

  console->info("Starting the VSCP TCP/IP daemon...");
  console->info("Configfile = {}", strcfgfile);


#ifndef WIN32
  if (!daemonize(&sid)) {
    console->error("Failed to initialize daemon process.");
    return -1;
  }

  if (!gbDontRunAsDaemon) {
    if (!writePidFile(PID_FILE, sid)) {
      console->warn("Writing pid file {} failed (access rights?).", PID_FILE);
    }
    else {
      gbPidFileWritten = true;
      console->debug("Writing pid file [{}] sid={}", PID_FILE, static_cast<unsigned int>(sid));
    }
  }
#endif // WIN32

#ifndef WIN32
  if (chdir((const char *) rootFolder.c_str())) {
    console->warn("Failed to change dir to rootdir.");
    if (-1 == chdir("/var/lib/vscp/vscpd")) {
      console->warn("Unable to chdir to home folder [/var/lib/vscp/vscpd] errno={} ({})", errno, strerror(errno));
    }
  }

  setupSignalHandlers();
#endif // !WIN32

  // Create the control object
  gpobj = new CControlObject();

  // Statistics over UDP (only with -u)
  {
    std::string version = VSCPD_DISPLAY_VERSION;
    if (0 == version.rfind("Version: ", 0)) {
      version.erase(0, 9);
    }
    gpobj->m_statsUdp.setDaemon("vscp-tcpip-daemon", version);
    for (const std::string &target : gStatsTargets) {
      std::string err;
      if (!gpobj->m_statsUdp.addTarget(target, err)) {
        console->critical("Statistics collector -u {}: {}", target, err);
#ifndef WIN32
        removePidFile();
#endif
        delete gpobj;
        gpobj = nullptr;
        return EXIT_FAILURE;
      }
      console->info("Sending connection statistics to {}", target);
    }
  }

  if (!gpobj->init(strcfgfile, rootFolder)) {
    console->critical("Can't initialize daemon. Exiting.");
#ifndef WIN32
    removePidFile();
#endif
    // The control object logs in its destructor, so delete it before the
    // loggers are shut down (the other order crashes)
    delete gpobj;
    gpobj = nullptr;
    spdlog::drop_all();
    spdlog::shutdown();
    return EXIT_FAILURE;
  }

  bool success = true;
#ifdef WIN32
  if (serviceStatusHandle) {
    std::lock_guard<std::mutex> lock(serviceMutex);
    serviceControl = gpobj;
    if (serviceStopRequested) {
      gpobj->m_bQuit = true;
    }
    else if (!reportServiceStatus(SERVICE_RUNNING)) {
      gpobj->m_bQuit = true;
      success = false;
    }
  }
#endif

  // init() has set up logging as configured
  console = spdlog::default_logger();

  console->debug("vscpd: run.");

  if (!gpobj->run()) {
    success = false;
    console->critical("vscpd: Unable to start the vscpd application. Exiting.");
#ifndef WIN32
    removePidFile();
#endif
  }

#ifdef WIN32
  if (serviceStatusHandle) {
    std::lock_guard<std::mutex> lock(serviceMutex);
    if (!reportServiceStatus(SERVICE_STOP_PENDING)) success = false;
  }
#endif

  console->debug("vscpd: cleanup.");

  if (!gpobj->cleanup()) {
    console->critical("vscpd: Unable to clean up the vscpd application.");
    success = false;
  }

  console->debug("vscpd: Deleting the control object.");
#ifdef WIN32
  {
    std::lock_guard<std::mutex> lock(serviceMutex);
    serviceControl = nullptr;
  }
#endif
  delete gpobj;

#ifndef WIN32
  // The pid file written at start (only when running as a daemon)
  removePidFile();
#endif
  gpobj = NULL;

  console->info("vscpd: Bye, bye.");

  spdlog::drop_all();
  spdlog::shutdown();

  return success ? EXIT_SUCCESS : EXIT_FAILURE;
}

#ifdef WIN32
// Windows service: the service's main function; runs the daemon
static void WINAPI
serviceMain(DWORD, LPSTR*)
{
  serviceStatusHandle = RegisterServiceCtrlHandlerExA(serviceName, serviceHandler, nullptr);
  if (!serviceStatusHandle) {
    spdlog::error("RegisterServiceCtrlHandlerEx failed: {}", GetLastError());
    return;
  }
  {
    std::lock_guard<std::mutex> lock(serviceMutex);
    if (!reportServiceStatus(SERVICE_START_PENDING)) return;
  }
  serviceResult = runDaemon(serviceArgc, serviceArgv);
  std::lock_guard<std::mutex> lock(serviceMutex);
  reportServiceStatus(SERVICE_STOPPED,
                      serviceResult == EXIT_SUCCESS ? NO_ERROR : ERROR_PROCESS_ABORTED);
}
#endif

int
main(int argc, char** argv)
{
#ifdef WIN32
  bool consoleMode = false;
  std::vector<char*> arguments(argv, argv + argc);
  char standalone[] = "-s";
  for (int i = 1; i < argc; ++i) {
    if (!strcmp(argv[i], "--console")) {
      arguments[i] = standalone;
      consoleMode = true;
    }
    else if (!strcmp(argv[i], "-s") || !strcmp(argv[i], "-h") ||
             !strcmp(argv[i], "-v") || !strcmp(argv[i], "-g")) {
      consoleMode = true;
    }
    else if (!strcmp(argv[i], "-c") || !strcmp(argv[i], "-r") ||
             !strcmp(argv[i], "-k") || !strcmp(argv[i], "-d")) {
      ++i;
    }
  }
  arguments.push_back(nullptr);
  if (consoleMode) return runDaemon(argc, arguments.data());
  serviceArgc = argc;
  serviceArgv = arguments.data();
  SERVICE_TABLE_ENTRYA table[] = {
    {serviceName, serviceMain},
    {nullptr, nullptr}
  };
  if (!StartServiceCtrlDispatcherA(table)) {
    fprintf(stderr, "Service dispatcher failed (%lu). Use --console for interactive execution.\n",
            static_cast<unsigned long>(GetLastError()));
    return EXIT_FAILURE;
  }
  return serviceResult;
#else
  // getopt() may permute argv: keep the original arguments for a restart
  std::vector<std::string> original(argv, argv + argc);

  int rv = runDaemon(argc, argv);

  if (gbRestartDaemon) {
    // RESTART: the daemon has shut down in order (sockets closed, drivers
    // stopped); start it again in this process with the same arguments.
    std::vector<char *> args;
    for (std::string &arg : original) {
      args.push_back(&arg[0]);
    }
    args.push_back(nullptr);
#ifdef __linux__
    execv("/proc/self/exe", args.data());
#endif
    execvp(args[0], args.data());
    // Only reached when exec failed
    fprintf(stderr, "vscpd: restart failed: %s\n", strerror(errno));
    return EXIT_FAILURE;
  }
  return rv;
#endif
}

///////////////////////////////////////////////////////////////////////////////
// copyleft

// Print the license (-g)
void
copyleft(void)
{
  fprintf(stderr, "\n\n");
  fprintf(stderr, "vscpd - ");
  fprintf(stderr, VSCPD_DISPLAY_VERSION);
  fprintf(stderr, "\n");
  fprintf(stderr, VSCPD_COPYRIGHT);
  fprintf(stderr, "\n");
  fprintf(stderr, "\n");
  fprintf(stderr,
          "This program is distributed under the GNU General Public License, "
          "version 2 only.\n"
          "The complete license text is provided in the LICENSE file.\n");
  fprintf(stderr, "\n");
}

///////////////////////////////////////////////////////////////////////////////
// help

// Print the command line help (-h)
void
help(char *szPrgname)
{
  fprintf(stderr,
          "Usage: %s [-hg] [-r rootfolder] [-c config-file] [-k key] "
          "[-u host:port] -dd0,d1,d2...\n",
          szPrgname);
  fprintf(stderr, "\t-h\tThis help message.\n");
  fprintf(stderr, "\t-v\tPrint version. \n");
  fprintf(stderr, "\t-s\tStandalone (don't run as daemon). \n");
#ifdef WIN32
  fprintf(stderr, "\t--console\tRun interactively instead of as a Windows service.\n");
#endif
  fprintf(stderr, "\t-r\tSpecify VSCP root folder (default:%s). \n", VSCPD_DEFAULT_ROOT_FOLDER);
  fprintf(stderr, "\t-c\tSpecify a configuration file (with path). \n");
  fprintf(stderr, "\t-k\t32 byte encryption key string in hex format. \n");
  fprintf(stderr, "that should be used (default: %s).\n", VSCPD_DEFAULT_CONFIG_FILE);
  fprintf(stderr, "\t-g\tPrint GPLv2 license notice.\n");
  fprintf(stderr, "\t-u\tSend connection statistics (JSON over UDP) to a collector at host:port\n");
  fprintf(stderr, "\t\t([address]:port for IPv6). Can be given more than once. Off by default.\n");
}
