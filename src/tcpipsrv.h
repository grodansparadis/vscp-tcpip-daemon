// tcpipclientthread.h
//
// This file is part of the VSCP (https://www.vscp.org)
//
// Copyright (C) 2000-2027 Ake Hedman, Grodans Paradis AB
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

/*!
    @brief Functionality for the VSCP TCP/IP server
    This includes managing client connections, handling commands, and
   facilitating communication over TCP/IP. It provides an interface for sending
   and receiving VSCP events, managing user sessions, and enforcing access
   control based on user privileges.

    The object is owned by the application ControlObject which holds users and
   clients
*/

#if !defined(VSCP_TCPIPSRV_H__INCLUDED_)
#define VSCP_TCPIPSRV_H__INCLUDED_

#include "mongoose.h"

#include <atomic>

#include "clientlist.h"
#include "controlobject.h"
#include "securemem.h"
#include "userlist.h"
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

#define VSCP_TCPIP_SRV_RUN  0
#define VSCP_TCPIP_SRV_STOP 1

#define VSCP_TCPIP_COMMAND_LIST_MAX 200 // Max number of saved old commands

#define VSCP_TCP_MAX_CLIENTS 1024

#define MSG_WELCOME       "Welcome to the VSCP daemon.\r\n"
#define MSG_OK            "+OK - Success.\r\n"
#define MSG_GOODBY        "+OK - Connection closed by client.\r\n"
#define MSG_GOODBY2       "+OK - Connection closed.\r\n"
#define MSG_USERNAME_OK   "+OK - User name accepted, password please\r\n"
#define MSG_PASSWORD_OK   "+OK - Ready to work.\r\n"
#define MSG_QUEUE_CLEARED "+OK - All events cleared.\r\n"
#define MSG_RECEIVE_LOOP                                                       \
    "+OK - Receive loop entered. QUITLOOP to terminate.\r\n"
#define MSG_QUIT_LOOP "+OK - Quit receive loop.\r\n"

#define MSG_ERROR           "-OK - Error\r\n"
#define MSG_UNKNOWN_COMMAND "-OK - Unknown command\r\n"
#define MSG_PARAMETER_ERROR "-OK - Invalid parameter or format\r\n"
#define MSG_BUFFER_FULL     "-OK - Buffer Full\r\n"
#define MSG_NO_MSG          "-OK - No event(s) available\r\n"

#define MSG_PASSWORD_ERROR "-OK - Invalid username or password.\r\n"
#define MSG_NOT_ACCREDITED "-OK - Need to log in to perform this command.\r\n"
#define MSG_INVALID_USER   "-OK - Invalid user.\r\n"
#define MSG_NEED_USERNAME                                                      \
    "-OK - Need a Username before a password can be entered.\r\n"

#define MSG_MAX_NUMBER_OF_CLIENTS "-OK - Max number of clients connected.\r\n"
#define MSG_INTERNAL_ERROR        "-OK - Server Internal error.\r\n"
#define MSG_INTERNAL_MEMORY_ERROR "-OK - Internal Memory error.\r\n"
#define MSG_INVALID_REMOTE_ERROR  "-OK - Invalid or unknown peer.\r\n"

#define MSG_LOW_PRIVILEGE_ERROR                                                \
    "-OK - User need higher privilege level to perform this operation.\r\n"
#define MSG_INTERFACE_NOT_FOUND  "-OK - Interface not found.\r\n"
#define MSG_UNABLE_TO_SEND_EVENT "-OK - Unable to send event.\r\n"

#define MSG_VARIABLE_NOT_DEFINED "-OK - Variable is not defined.\r\n"
#define MSG_VARIABLE_MUST_BE_EVENT_TYPE                                        \
    "-OK - Variable must be of event type.\r\n"
#define MSG_VARIABLE_NOT_STOCK                                                 \
    "-OK - Operation does not work with stock variables.\r\n"
#define MSG_VARIABLE_NO_SAVE     "-OK - Variable could not be saved.\r\n"
#define MSG_VARIABLE_NOT_NUMERIC "-OK - Variable is not numeric.\r\n"
#define MSG_VARIABLE_UNABLE_ADD  "-OK - Unable to add variable.\r\n"

#define MSG_NO_TCPIP_ERROR                                                     \
    "-OK - User does not have rights to use tcp/ip interface.\r\n"

#define MSG_NO_RIGHTS_ERROR                                                    \
    "-OK - User does not have rights to perform this operation.\r\n"

#define MSG_INTERFACE_NOT_FOUND "-OK - Interface not found.\r\n"

#define MSG_VARIABLE_NOT_DEFINED "-OK - Variable is not defined.\r\n"
#define MSG_MOT_ALLOWED_TO_SEND_EVENT                                          \
    "-OK - Not allowed to sen this event (contact admin).\r\n"
#define MSG_INVALID_PATH           "-OK - Invalid path.\r\n"
#define MSG_FAILED_TO_GENERATE_SID "-OK - Failed to generate sid.\r\n"

#define MSG_FAILED_TO_CREATE_TABLE                                             \
    "-OK - Failed to create (one or more) table(s).\r\n"
#define MSG_FAILED_TO_ADD_TABLE_TO_DB                                          \
    "-OK - Failed to add table to database.\r\n"
#define MSG_FAILED_TO_INIT_TABLE   "-OK - Failed to initialize table.\r\n"
#define MSG_FAILED_GET_TABLE_NAMES "-OK - Failed to get table names.\r\n"
#define MSG_FAILED_UNKNOWN_TABLE                                               \
    "-OK - No table with that name can be found.\r\n"
#define MSG_FAILED_TABLE_NAME_IN_USE                                           \
    "-OK - This table name is already in use.\r\n"
#define MSG_FAILED_TO_PREPARE_TABLE "-OK - Failed to prepare table search.\r\n"
#define MSG_FAILED_TO_FINALIZE_TABLE                                           \
    "-OK - Failed to finalize table search.\r\n"
#define MSG_FAILED_TO_CLEAR_TABLE  "-OK - Failed to clear table.\r\n"
#define MSG_FAILED_TO_WRITE_TABLE  "-OK - Failed to write data to table.\r\n"
#define MSG_FAILED_TO_REMOVE_TABLE "-OK - Failed to remove table.\r\n"

typedef const char* (*COMMAND_METHOD)(void);

// Forward declarations
class tcpipClientObj;

/*!
    Class that defines one command
*/
typedef struct {
    std::string m_strCmd;    // Command name
    uint8_t m_securityLevel; // Security level for command (0-15)
} structCommand;

// ----------------------------------------------------------------------------

// Listener used when the configuration has no tcpip interface-address
#define VSCPD_DEFAULT_TCPIP_INTERFACE "tcp://127.0.0.1:9598"

/*!
    @brief This class implements the server code for handling individual TCP/IP
   client connections.
*/

class CTcpipSrv {

  public:
    struct ListenerContext {
        bool tls = false;
    };

    /// Constructor
    CTcpipSrv(CControlObject* obj = nullptr);

    /// Destructor
    ~CTcpipSrv();

    /*!
     * Send a binary protocol frame: encrypted as the client chose and
     * authenticated with the HMAC key if one is configured. On failure the
     * connection is closed.
     * @param conn Client connection
     * @param frame The frame, with its CRC
     * @return false if the frame could not be encoded or sent
     */
    bool writeBinaryFrame(struct mg_connection* conn,
                          std::vector<uint8_t> frame);
    /*!
     * Send a binary reply frame for a command.
     * @param conn Client connection
     * @param command The command answered
     * @param error VSCP_ERROR_SUCCESS or the error code
     * @param arguments Reply arguments
     * @return false if the reply could not be built or sent
     */
    bool writeBinaryReply(struct mg_connection* conn,
                          uint16_t command,
                          uint16_t error,
                          const std::vector<uint8_t>& arguments = {});
    /*!
     * Handle one decoded binary frame: an event to send, or a command.
     * @param conn Client connection
     * @param frame The decoded frame (header removed, CRC checked)
     */
    void handleBinaryFrame(struct mg_connection* conn,
                           const std::vector<uint8_t>& frame);
    /*!
     * Take the complete commands (text mode: lines) or frames (binary
     * mode) from the receive buffer and handle them. A partial frame is
     * left for later; a login being checked pauses input.
     * @param conn Client connection
     */
    void handleIncomingData(struct mg_connection* conn);

    /*!
     * Skip a stalled incomplete binary frame and resume searching for
     * the next frame. Called from polling.
     * @param conn Client connection
     * @param now Current time in milliseconds
     */
    void checkBinaryReceiveTimeout(struct mg_connection* conn, uint64_t now);

    /*!
     * Discard received binary bytes that do not start a valid frame.
     * The first discard after a valid frame logs a warning and sends one
     * reply with command 0xFFFF and VSCP_ERROR_INVALID_FRAME.
     * @param conn Client connection
     * @param count Number of bytes to discard
     */
    void discardBinaryInput(struct mg_connection* conn, size_t count);
    /*!
     * An event frame from a binary client: check the client's rights (as
     * for SEND, including the protocol and HLO class rights), then put the
     * event in the main receive queue, from which it goes to the other
     * clients and the drivers.
     * @param conn Client connection
     * @param frame The event frame
     * @return VSCP_ERROR_SUCCESS, or the error for the reply
     */
    uint16_t enqueueBinaryEvent(struct mg_connection* conn,
                                const std::vector<uint8_t>& frame);

    /*!
     * Write string to client
     * If encryption is activated this routine will encrypt
     * the string before sending it,
     * @param conn Pointer to the client connection.
     * @param str String to write.
     * @param bAddCRLF If true crlf will be added to string
     * @return True on success, false on failure
     */
    bool write(struct mg_connection* conn,
               std::string& str,
               bool bAddCRLF = false);

    /*!
     * Write string to client
     * @param conn Pointer to the client connection.
     * @param buf Pointer to string to write
     * @param len Number of characters to write.
     * @return True on success, false on failure
     */
    bool write(struct mg_connection* conn, const char* buf, size_t len);

    /*!
     * read string (crlf terminated) from input queue
     * If encryption is activated the string will be decrypted
     * before it is returned.
     * @param conn Pointer to the client connection.
     * @param str String that will get read data
     * @return True on success (there is data to read), false on failure
     */
    bool read(struct mg_connection* conn, std::string& str);

    /*!
        When a command is received on the TCP/IP interface the command handler
       is called.

        @param conn Pointer to the client connection.
        @param strCommand The command string to handle.
        @return Result of command handling.
    */
    int commandHandler(struct mg_connection* conn,
                       const std::string& strCommand);

    /*!
        Check if a user has been verified
        @param conn Pointer to the client connection.
        @return true if verified, else false.
    */
    bool isVerified(struct mg_connection* conn);

    /*!
        Check if a user has enough privilege
        @param conn Pointer to the client connection.
        @param reqiredPrivilege Privileges required to do operation.
        @return true if yes, else false.
    */
    bool checkPrivilege(struct mg_connection* conn,
                        unsigned long reqiredPrivilege);

    /*!
        Client send event

        @param conn Pointer to the client connection.
        @return void.

        @note This function handles sending an event from the client to the
       server.
    */
    void handleClientSend(struct mg_connection* conn);

    /*!
        Client receive

        @param conn Pointer to the client connection.
        @return void.

        @note This function handles receiving an event from the server to the
       client.
    */
    void handleClientReceive(struct mg_connection* conn);

    /*!
        sendOneEventFromQueue
        @param 	bStatusMsg True if response messages (+OK/-OK) should be sent.
       Default.
        @return True on success/false on failure.
    */
    bool sendOneEventFromQueue(struct mg_connection* conn,
                               bool bStatusMsg = true);

    /*!
        Client data available

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientDataAvailable(struct mg_connection* conn);

    /*!
        Client clear input queue

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientClearInputQueue(struct mg_connection* conn);

    /*!
        Client get status

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientGetStatistics(struct mg_connection* conn);

    /*!
        Client get status

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientGetStatus(struct mg_connection* conn);

    /*!
        Client get channel GUID

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientGetChannelGUID(struct mg_connection* conn);

    /*!
        Client set channel ID

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientSetChannelGUID(struct mg_connection* conn);

    /*!
        Client get version

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientGetVersion(struct mg_connection* conn);

    /*!
        Client set filter

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientSetFilter(struct mg_connection* conn);

    /*!
        Client set mask

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientSetMask(struct mg_connection* conn);

    /*!
        Client issue user
        @param conn Pointer to the client connection.
        @return True on success/false on failure.
    */
    void handleClientUser(struct mg_connection* conn);

    /*!
        Client issue password
        @param conn Pointer to the client connection.
        @return True on success/false on failure.
    */
    bool handleClientPassword(struct mg_connection* conn);

    /*!
        The rest of a login when the password was checked: the host check,
        the reply and the user's filter. False: the login failed (the
        connection should be closed).
    */
    bool finishClientPassword(struct mg_connection* conn, bool passwordOk);

    /*!
        Passwords are checked (Argon2id, about 0.2 s and 64 MB each) by a few
        login threads, not by the server thread, so that a login does not make
        all other clients wait. Started and stopped by the server thread.
    */
    void startLoginThreads(void);
    void stopLoginThreads(void);

    /// The login of conn was checked: finish it (server thread)
    void checkLoginResult(struct mg_connection* conn);

    /// The connection is gone: forget its login
    void forgetLogin(unsigned long connId);

    /*!
        Handle challenge for the client.

        @param conn Pointer to the client connection.
        @return void.
     */
    void handleChallenge(struct mg_connection* conn);

    /*!
        Handle get channel ID
        @param conn Pointer to the client connection.
    */
    void handleClientGetChannelID(struct mg_connection* conn);

    /*!
        Handle RcvLoop
        @param conn Pointer to the client connection.
    */
    void handleClientRcvLoop(struct mg_connection* conn);

    /*!
        Handle quitting the receive loop for the client.
        @param conn Pointer to the client connection.
    */
    void handleClientQuitRcvLoop(struct mg_connection* conn);

    /*!
        Client Help
        @param conn Pointer to the client connection.
        @return void.
      */
    void handleClientHelp(struct mg_connection* conn);

    /*!
        Client Test

        @param conn Pointer to the client connection.
        @return void.
      */
    void handleClientTest(struct mg_connection* conn);

    /*!
        Client Restart

        @param conn Pointer to the client connection.
        @return void.
      */
    void handleClientRestart(struct mg_connection* conn);

    /*!
        Client Shutdown

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientShutdown(struct mg_connection* conn);

    /*!
        Client REMOTE command

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientRemote(struct mg_connection* conn);

    /*!
        Client CLIENT/INTERFACE command

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientInterface(struct mg_connection* conn);

    /*!
        Client INTERFACE LIST command

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientInterface_List(struct mg_connection* conn);

    /*!
        Client INTERFACE UNIQUE command

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientInterface_Unique(struct mg_connection* conn);

    /*!
        Client INTERFACE NORMAL command

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientInterface_Normal(struct mg_connection* conn);

    /*!
        Client INTERFACE CLOSE command

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientInterface_Close(struct mg_connection* conn);

    /*!
        Client INTERFACE LINK command. Links the session to another
        interface, selected by client id or GUID.
        @param conn Pointer to the Mongoose connection
    */
    void handleClientInterface_Link(struct mg_connection* conn);

    /*!
        Client WhatCanYouDo command

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientCapabilityRequest(struct mg_connection* conn);

    /*!
        Client Measurement

        @param conn Pointer to the client connection.
        @return void.
    */
    void handleClientMeasurement(struct mg_connection* conn);

    /*!
        Stop the TCP/IP server.

        This function sets the run flag to false, signaling the server to stop
        its operations. It should be called when the server needs to be
        gracefully terminated.

        All worker threads will be terminated to ensure a clean shutdown.
    */
    void stopServer(void) { m_bRun = false; };

    /*!
        Check if the server is no longer running.

        @return true if the server has been stopped, false otherwise.
    */
    bool isWorking(void) { return m_bRun; };

    /*!
        Get the current command for the client connection.

        @return The current command string.
    */
    std::string& getCurrentCommand() { return m_currentCommand; };

    /*!
        Set the current command for the client connection.

        @param cmd The command string to set as the current command.
    */
    void setCurrentCommand(const std::string& cmd)
    {
        // The previous command may have held a password.
        secure_wipe(m_currentCommand);
        m_currentCommand.assign(cmd);
        vscp_trim(m_currentCommand);
    };

    /*!
        Wipe the current command buffer, including spare capacity.
    */
    void wipeCurrentCommand(void) { secure_wipe(m_currentCommand); };

    /*!
        Get the last command processed for the client connection.

        @return The last command string.
    */
    std::string& getLastCommand() { return m_lastCommand; };

    /*!
        Set the last command processed for the client connection.

        @param cmd The command string to set as the last command.
    */
    void setLastCommand(const std::string& cmd)
    {
        secure_wipe(m_lastCommand);
        m_lastCommand.assign(cmd);
    };

    /*!
        Check if the current command starts with the specified prefix.

        @param cmd The command prefix to check.
        @param bFix If true, remove the prefix from the current command.
        @return true if the current command starts with the specified prefix,
       false otherwise.
    */
    bool commandStartsWith(const std::string& cmd, bool bFix = false);

    // ----------------------------------------------------------------------------

    /// Getters/setters

    /*!
        Get the interface address for the TCP/IP connection.
        @param idx The index of the interface address to retrieve.
        @return The address of the interface at the specified index.
            Returns an empty string if the index is out of range.
    */
    std::string getInterfaceAddress(int idx=0) const { return (m_interfaceAddressList.empty() || idx >= m_interfaceAddressList.size()) ? "" : m_interfaceAddressList[idx]; }

    /*!
        Get the number of interface addresses configured for the TCP/IP connection.
    */
    size_t getInterfaceAddressCount() const { return m_interfaceAddressList.size(); }

    ListenerContext* addListenerContext(bool tls)
    {
        auto context = std::make_unique<ListenerContext>();
        context->tls = tls;
        ListenerContext* ptr = context.get();
        m_listenerContexts.push_back(std::move(context));
        return ptr;
    }

    void clearListenerContexts() { m_listenerContexts.clear(); }

    /*!
        Set interface address
        Examples for IPv4: 80, 443s, 127.0.0.1:3128, 192.0.2.3:8080s
        Examples for IPv6: [::]:80, [::1]:80
    */
    void setInterfaceAddress(const std::string& str)
    {
        m_interfaceAddressList.push_back(str);
    };

    void setInterfaceAddress(const std::vector<std::string>& addressarray)
    {
        m_interfaceAddressList = addressarray;
    };

    /*!
        Get the TLS options for the TCP/IP server instance.

        @return Reference to the TLS options structure.
    */
    mg_tls_opts& getTlsOpts() { return m_tcpip_tls_opts; }

    /*!
        Set TLS option contents while retaining their storage for the lifetime
        of the server.
    */
    void setTlsOptions(const std::string& ca,
                       const std::string& cert,
                       const secure_string& key,
                       const std::string& name)
    {
        m_tls_ca              = ca;
        m_tls_cert            = cert;
        m_tls_key             = key;
        m_tls_name            = name;
        m_tcpip_tls_opts.ca   = mg_str(m_tls_ca.c_str());
        m_tcpip_tls_opts.cert = mg_str(m_tls_cert.c_str());
        m_tcpip_tls_opts.key  = mg_str(m_tls_key.c_str());
        m_tcpip_tls_opts.name = mg_str(m_tls_name.c_str());
    }

    /*!
        Getter/setter for control object
    */
    void setControlObjectPointer(CControlObject* pobj) { m_pCtrlObj = pobj; };
    CControlObject* getControlObject(void) { return m_pCtrlObj; };

  public:
    /*!
        Mongoose event manager for handling TCP/IP connections.
        This manager is responsible for managing all network events,
        timers, and wakeup mechanisms for the TCP/IP server instance.
    */
    struct mg_mgr m_mgr;

  private:
    // Passwords to check on the login threads
    struct LoginJob {
        unsigned long connId;
        std::string hash;
        std::string password;
    };
    void loginThread(void);
    static const size_t LOGIN_THREADS      = 2;  // Each check uses 64 MB
    static const size_t MAX_WAITING_LOGINS = 64; // More fail as "busy"
    std::mutex m_loginMutex;
    std::condition_variable m_loginCv;
    std::deque<LoginJob> m_loginJobs;
    std::set<unsigned long> m_loginWaiting;       // Connections whose password is checked
    std::map<unsigned long, bool> m_loginResults; // Checked, not yet finished
    std::vector<std::thread> m_loginThreads;
    bool m_loginStop = false;

    // --- Member variables ---

    /*!
        @brief Control object for the TCP/IP server instance.
        This object provides access to the core control functionalities required
       by the TCP/IP server instance. The control object holds configurations
       and state information necessary for the TCP/IP server to operate
       correctly. It should be properly initialized before the TCP/IP server
       starts handling client connections.
    */
    CControlObject* m_pCtrlObj;

    /// @brief Run baby run flag
    // Cleared by stopServer() from another thread, read by the server loop
    std::atomic<bool> m_bRun{ true };

    /*!
        Interface used for TCP/IP connection(s) One or many
        Examples for IPv4: 80, 127.0.0.1:9598,
            192.0.2.3:9598,
            tcp://192.0.2.3:9599,
            ssl://192.0.2.3:9598.
            tls://192.0.2.3:9598
        Examples for IPv6: [::]:9598,
            [::1]:9598,
            tcp://[::1]:9598,
            tcp://[::1]:9598,
            ssl://[::1]:9598,
            tls://[::1]:9598
    */
    std::vector<std::string> m_interfaceAddressList;
    std::vector<std::unique_ptr<ListenerContext>> m_listenerContexts;

    /*!
        tcp/ip SSL settings

        ca - Certificate Authority, an mg_str. Used to verify the certificate
       that the other end sends to us. If NULL, then server authentication for
       clients and client authentication for servers are disabled.
       If ca is set but cert is NULL, then only server authentication is
       performed.

       cert - Our own certificate; an mg_str. If NULL, then we don't
       authenticate ourselves to the other peer.

       key - Our own private key; an mg_str. Sometimes, a certificate and its
       key are bundled in a single PEM file, in which case the values for cert
       and key could be the same

       name - Server name; an mg_str. If not empty, enable server name
       verification.

        NOTE: if both ca and cert are set, then two-way (mutual) TLS
       authentication is enabled, both sides authenticate each other. Usually,
       for one-way (server) TLS authentication, server connections set both key
       and cert, whilst clients only ca and/or possibly name.
    */
    mg_tls_opts m_tcpip_tls_opts;
    std::string m_tls_ca;
    std::string m_tls_cert;
    secure_string m_tls_key; // Private key, kept in locked memory
    std::string m_tls_name;

    // Saved return value for last sockettcp operation
    size_t m_rv;

    /*!
        The current command being processed for the client connection.
    */
    std::string m_currentCommand;

    /*!
        The last command processed for the client connection.
    */
    std::string m_lastCommand;

    // /*!
    //     @brief Map of client items indexed by their unique ID.
    //     This map allows quick lookup of client items based on their unique
    //     identifier.
    // */
    // std::map<unsigned long, CClientItem*> m_clientMapById;

    // *************************************************************************

};

#endif
