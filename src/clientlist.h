// ClientList.h: interface for the CClientList class.
//
// This file is part of the VSCP (https://www.vscp.org)
//
// Copyright (C) 2000-2026 Ake Hedman,
// Ake Hedman, the VSCP project, <info@vscp.org>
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
    @brief Functionality for managing connected clients in the VSCP system.
    This includes handling client connections, managing input queues, and
   associating clients with specific interface types. It provides an interface
   for sending and receiving VSCP events, managing client sessions, and
   enforcing access control based on client capabilities. The object is owned by
   the application ControlObject which holds users and clients.

    The object is owned by the application ControlObject which holds users and
   clients
*/

#if !defined(CLIENTLIST_H__B0190EE5_E0E8_497F_92A0_A8616296AF3E__INCLUDED_)
#define CLIENTLIST_H__B0190EE5_E0E8_497F_92A0_A8616296AF3E__INCLUDED_

// Robust Windows platform detection for GitHub Actions and various build
// environments
#if defined(_WIN32) || defined(_WIN64) || defined(__WIN32__) ||                \
  defined(__TOS_WIN__) || defined(__WINDOWS__)
#ifndef WIN32
#define WIN32
#endif
#ifndef _WIN32
#define _WIN32
#endif
#endif

#include <pthread.h>

#ifdef WIN32
#include <windows.h>
#endif

#include <guid.h>
#include <userlist.h>
#include <vscp.h>
#include <vscpdatetime.h>

#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <string>
#include <vector>

/// Forward declarations for classes and structs used in CClientItem
class CControlObject;
struct mg_connection;

/*!
    @brief Client Item representing a connected client in the system.
    A client has a device name, input queue, and is associated with a specific
   interface type. The class provides methods to manage the client's connection,
   interface type, and input queue. All clients has a unique client ID and may
   have specific permissions and capabilities based on their interface type. The
   class also defines various constants and enumerations for client IDs, levels,
   and interface types. A user is always associated with a client item.
*/

class CClientItem {

  public:
    // Predefined client id's
    static const uint16_t CLIENT_ID_NONE = 0; // No client id assigned
    static const uint16_t CLIENT_ID_DAEMON_WORKER =
      0xffff;                                          // Internal daemon worker
    static const uint16_t CLIENT_ID_INTERNAL = 0xfffe; // Internal client

    /*!
        Maximum default number of items in the client input queue
    */
    static const uint32_t CLIENT_ITEM_MAX_SEND_QUEUE_SIZE = 20000;

    /*!
        VSCP levels
    */
    enum CLIENT_ITEM_LEVEL { CLIENT_ITEM_LEVEL1 = 0, CLIENT_ITEM_LEVEL2 };

    /*!
        Client interface types
    */
    enum CLIENT_ITEM_INTERFACE_TYPE {
        CLIENT_ITEM_INTERFACE_TYPE_NONE = 0,
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_INTERNAL,  // 1 Daemon internal
        CLIENT_ITEM_INTERFACE_TYPE_DRIVER_LEVEL1,    // 2 Level I drivers
        CLIENT_ITEM_INTERFACE_TYPE_DRIVER_LEVEL2,    // 3 Level II drivers
        CLIENT_ITEM_INTERFACE_TYPE_DRIVER_LEVEL3,    // 4 Level III drivers
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_TCPIP,     // 5 TCP/IP interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_UDP,       // 6 UDP interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_WEB,       // 7 WEB interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_WEBSOCKET, // 8 Websocket interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_REST,      // 9 REST interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_MULTICAST, // 10 Multicast interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_MULTICAST_CH, // 11 Multicast channel
                                                        // interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_MQTT,         // 12 MQTT interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_COAP,         // 13 COAP interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_DISCOVERY,  // 14 Discovery interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_JAVASCRIPT, // 15 JavaScript interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_LUA,        // 16 LUA Script interface
        CLIENT_ITEM_INTERFACE_TYPE_CLIENT_VSCP_LINK,  // 17 VSCP Link session
                                                      // linked to an interface
    };

  public:
    /// Constructor
    CClientItem();
    CClientItem(CControlObject* pControl,
                CLIENT_ITEM_INTERFACE_TYPE type,
                struct mg_connection* conn);

    /// Destructor
    ~CClientItem();

  public:
    // Getters/Setters

    /*!
        Set device name
        @param name Name to set
    */
    void setDeviceName(const std::string& name);

    /*!
        Get device name
    */
    std::string getDeviceName(void) { return m_strDeviceName; };

    /*!
        Get the size of the client send queue
        @return Number of events in the send queue
    */
    size_t getClientSendQueueSize(void);

    /*!
        Wait for an event to be added to the client input queue.
        @param timeoutMs Maximum time to wait in milliseconds
        @return 0 when signaled, -1 on timeout or error
    */
    int waitForSendQueueEvent(uint32_t timeoutMs);

    /*!
        Get event from the client send queue
        @param bRemove Flag indicating whether to remove the event from the
       queue
        @return Event from the client send queue, or NULL if the queue is empty
    */
    vscpEvent* getEventFromSendQueue(bool bRemove);

    /*!
        Get client on string form
        "id,type,GUID,name,dt-created(UTC),open-flag"
        @return Client info on string form
    */
    std::string getClientItemAsString(void);

    /*!
        Add an event to the send queue
        @param pEvent Event to add
        @return True if the event was successfully added, false otherwise
    */
    bool addEventToSendQueue(vscpEvent* pEvent);

    /*!
    Get event from the send queue
        @return Event from the send queue, or NULL if the queue is empty
    */
    vscpEvent* getEventFromSendQueue(void);

    /*!
        Clear the send queue of all events
        @return None
    */
    void clearSendQueue(void);

    size_t getSendQueueSize(void) { return m_sendQueue.size(); }

    /*!
        Check if the client is connected.
        @return true if connected, else false.
    */
    bool isConnected(void);

    // **************************************************************************
    //                         Getters and setters
    // **************************************************************************

    /// Set control object
    void setControlObject(CControlObject* pCtrlObj) { m_pCtrlObj = pCtrlObj; };

    /// Get control object
    CControlObject* getControlObject(void) { return m_pCtrlObj; };

    /*!
        Set the client ID
        @param id Client ID to set
    */
    void setClientID(uint16_t id) { m_clientID = id; };

    /*!
        Get the client ID
        @return Client ID
    */
    uint16_t getClientID(void) { return m_clientID; };

    /*!
        Get user item
        @return Shared pointer to the selected user, or nullptr if it was
                deleted or no user is selected
    */
    CUserItemPtr getUserItem(void) const { return m_userItem.lock(); };

    /*!
        Set user item
        @param pUserItem Shared pointer to the user to select
    */
    void setUserItem(const CUserItemPtr& pUserItem)
    {
        m_userItem       = pUserItem;
        m_bAuthenticated = false;
    };

    /*!
        Check whether this client has authenticated its selected user.
        @return true if authenticated, false otherwise
    */
    bool isAuthenticated(void) const { return m_bAuthenticated; };

    /*!
        Set this client's authentication status.
        @param authenticated true if authenticated, false otherwise
    */
    void setAuthenticated(bool authenticated)
    {
        m_bAuthenticated = authenticated;
    };

    /// Reset this client's authentication status.
    void resetAuthentication(void) { m_bAuthenticated = false; };

    /*!
        Set the receive loop status for this client.
        @param receiveLoop true if the client is in the receive loop, false otherwise
    */
    void setReceiveLoop(bool receiveLoop) { m_bReceiveLoop = receiveLoop; };

    /*!
        Get the receive loop status for this client.
        @return true if the client is in the receive loop, false otherwise
    */
    bool getReceiveLoop(void) { return m_bReceiveLoop; };

    /*!
        Check whether the client is in the receive loop.
        @return true if the client is in the receive loop, false otherwise
    */
    bool isReceiveLoopActive(void) { return m_bReceiveLoop; };

    bool isBinaryMode(void) const { return m_binaryMode; }
    void setBinaryMode(bool enabled) { m_binaryMode = enabled; }
    uint8_t getBinaryEncryption(void) const { return m_binaryEncryption; }
    void setBinaryEncryption(uint8_t encryption) { m_binaryEncryption = encryption; }
    uint16_t getBinaryCommand(void) const { return m_binaryCommand; }
    void setBinaryCommand(uint16_t command) { m_binaryCommand = command; }
    uint64_t getBinaryLoginDeadline(void) const { return m_binaryLoginDeadline; }
    void setBinaryLoginDeadline(uint64_t deadline) { m_binaryLoginDeadline = deadline; }
    /// The password is being checked on a login thread: hold further commands
    bool isLoginPending(void) const { return m_loginPending; }
    void setLoginPending(bool pending) { m_loginPending = pending; }
    uint64_t getBinaryPartialSince(void) const { return m_binaryPartialSince; }
    void setBinaryPartialSince(uint64_t since) { m_binaryPartialSince = since; }
    bool isBinaryResyncing(void) const { return m_binaryResyncing; }
    void setBinaryResyncing(bool resyncing) { m_binaryResyncing = resyncing; }

    /*!
      Get filter for VSCP events
      @return Filter for VSCP events
    */
    vscpEventFilter& getFilter(void) { return m_filter; };

    /*!
      Set filter for VSCP events
      @param filter Filter to set
    */
    void setFilter(const vscpEventFilter& filter) { m_filter = filter; };

    /*!
        Set the interface type
        @param type Interface type to set
    */
    void setInterfaceType(CLIENT_ITEM_INTERFACE_TYPE type) { m_type = type; };

    /*!
        Get the interface type
        @return Interface type
    */
    CLIENT_ITEM_INTERFACE_TYPE getInterfaceType(void) { return m_type; };

    /// Set client flags
    void setFlags(uint32_t flags) { m_flags = flags; };

    /// Get client flags
    uint32_t getFlags(void) { return m_flags; };

    /*!
        Set the interface GUID
        @param guid Interface GUID to set
    */
    void setInterfaceGUID(const cguid& guid) { m_guid = guid; };

    /*!
        Get the interface GUID
        @return Interface GUID
    */
    cguid getInterfaceGUID(void) { return m_guid; };

    /*!
        True if this client is a VSCP Link session that has been linked to
        another interface with INTERFACE LINK.
    */
    bool isLinkActive(void) const { return m_bLinkActive; };

    /// Client id of the interface this session is linked to (0 if none)
    uint16_t getLinkTargetClientID(void) const { return m_linkTargetClientId; };

    /*!
        Link this session to another interface. The session takes the GUID
        of that interface. The original GUID and type are saved the first
        time so they can be restored.
        @param targetId Client id of the interface to link to.
        @param guid GUID of the interface to link to.
    */
    void setLink(uint16_t targetId, const cguid& guid)
    {
        if (!m_bLinkActive) {
            m_linkRestoreGuid = m_guid;
            m_linkRestoreType = m_type;
        }
        m_guid               = guid;
        m_type               = CLIENT_ITEM_INTERFACE_TYPE_CLIENT_VSCP_LINK;
        m_linkTargetClientId = targetId;
        m_bLinkActive        = true;
    };

    /// Remove a link and restore the original GUID and type of the session.
    void clearLink(void)
    {
        if (m_bLinkActive) {
            m_guid               = m_linkRestoreGuid;
            m_type               = m_linkRestoreType;
            m_linkTargetClientId = 0;
            m_bLinkActive        = false;
        }
    };

    /*! Set connection
        @param conn Mongoose connection struct pointer ()
    */
    void setConnection(struct mg_connection* conn) { m_conn = conn; };

    /// get connection
    const struct mg_connection* getConnection(void) const { return m_conn; };

    /// Set open state
    void setOpen(bool open) { m_bOpen = open; };

    /// Get open state
    bool isOpen(void) { return m_bOpen; };

    /*!
        Get the date and time when the client was started
        @return Date and time when the client was started
    */
    vscpdatetime getDateTimeStarted(void) { return m_dtutc; };

    /*!
        Set the date and time when the client was started to the current UTC
       time
    */
    void setDateTimeStartedNow(void) { m_dtutc.setUTCNow(); };

    /*!
        Get the session ID for this client
        @return Session ID
    */
    std::string &getSessionId(void) { return m_sid; };

    /*!
        Set the session ID for this client
        @param sid Session ID to set
    */
    void setSessionId(const std::string& sid)
    {
        m_sid = sid;
    };

    // Clear session id
    void clearSessionId(void) { m_sid.clear(); };

    /*!
        Connection data for the statistics datagrams (see vscp-stats-udp.h).
        Only used by the TCP/IP server thread.
    */
    struct ConnectionStats {
        int64_t connectedAtMs = 0;   ///< Time of connect (ms since epoch)
        std::string remoteAddress;   ///< Client address
        unsigned remotePort = 0;     ///< Client port
        unsigned localPort  = 0;     ///< Server port the client connected to
        bool tls            = false; ///< Connected to a TLS listener
        uint64_t bytesIn    = 0;     ///< Bytes received from the client
        uint64_t bytesOut   = 0;     ///< Bytes sent to the client
        uint64_t eventsOut  = 0;     ///< Events delivered to the client
        unsigned loginFailures = 0;  ///< Failed login attempts

        /// The first failed logins: user name and reason
        struct LoginFailure {
            std::string user;
            std::string reason; ///< "unknown-user", "wrong-password", "host-denied"
        };
        std::vector<LoginFailure> failures;
    };

    ConnectionStats& getConnectionStats(void) { return m_connStats; };

    /*!
        Note a failed login for the statistics
        @param user User name that was tried (cut to 64 characters)
        @param reason "unknown-user", "wrong-password" or "host-denied"
    */
    void recordLoginFailure(const std::string& user, const char* reason)
    {
        m_connStats.loginFailures++;
        if (m_connStats.failures.size() < 5) {
            m_connStats.failures.push_back({ user.substr(0, 64), reason });
        }
    };

    /// Get status (reference)
    canalStatus& getStatus(void) { return m_status; };

    /// Set status
    void setStatus(canalStatus status) { m_status = status; };

    /// Get statistics (reference)
    canalStatistics& getStatistics(void) { return m_statistics; };

    /// Set statistics
    void setStatistics(canalStatistics statistics)
    {
        m_statistics = statistics;
    };

    /// Get the time when the client was last active
    uint32_t getActivityTimestamp(void) { return m_clientActivity; };

    /// Set the time when the client was last active
    void setActivityTimestamp(uint32_t timestamp)
    {
        m_clientActivity = timestamp;
    };

    /// Set connected status
    void setConnected(bool connected) { m_bConnected = connected; };

  private:
    /// Pointer to control object
    CControlObject* m_pCtrlObj;

    // **************************************************************************
    //                            send queue
    // **************************************************************************

    /*!
        This queue holds events that should be sent to the remote client.
    */
    std::deque<vscpEvent*> m_sendQueue;

    // Semaphore to signal that an event has been added to the send queue
#ifdef WIN32
    HANDLE m_semSendQueue;
#else
    sem_t m_semSendQueue;
#endif

    // Mutex handle that is used for sharing of the client object
    pthread_mutex_t m_mutexSendQueue;

    // --------------------------------------------------------------------------

    /*!
        Channel is open if set to true
        This is used to indicate if the client channel is currently open and
       available for communication. Open is NOT the same as being connected.
    */
    bool m_bOpen = false;

    /// Interface type: CANAL, TCP/IP
    CLIENT_ITEM_INTERFACE_TYPE m_type;

    /// @brief Mongoose connection struct pointer for this client
    struct mg_connection* m_conn;

    /// @brief Indicates if the client is currently connected.
    bool m_bConnected;

    /// Indicates whether this client has authenticated its selected user.
    bool m_bAuthenticated;

    /// Indicates whether the client is in the receive loop
    bool m_bReceiveLoop;

    bool m_binaryMode = false;
    uint8_t m_binaryEncryption = 0;
    uint16_t m_binaryCommand = 0;
    uint64_t m_binaryLoginDeadline = 0;
    bool m_loginPending            = false;

    /// Time (ms) the current incomplete binary frame started waiting, 0 if none.
    uint64_t m_binaryPartialSince = 0;

    /// True while discarding bytes to find the next valid binary frame.
    bool m_binaryResyncing = false;

    /// True when the session is linked to another interface (INTERFACE LINK)
    bool m_bLinkActive = false;

    /// Client id of the linked interface
    uint16_t m_linkTargetClientId = 0;

    /// Interface type to restore when the link is removed
    CLIENT_ITEM_INTERFACE_TYPE m_linkRestoreType = CLIENT_ITEM_INTERFACE_TYPE_NONE;

    /// GUID to restore when the link is removed
    cguid m_linkRestoreGuid;

    /// Client ID for this client item
    uint16_t m_clientID;

    /// Client flags
    uint32_t m_flags;

    /// Filter/mask for VSCP
    vscpEventFilter m_filter;

    /*!
        Interface GUID

        The GUID for a client have the following form MSB -> LSB

        0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0xFD ip-address ip-address ip-address
        ip-address Client-ID Client-ID 0 0

        ip-address ver 4 interface IP address
        Client-ID mapped id for this client

        This is the default address and it can be changed by the client
       application

    */
    cguid m_guid;

    /// Interface name
    std::string m_strDeviceName;

    /// Datetime UTC when created
    vscpdatetime m_dtutc;

    /// Channel state information
    canalStatus m_status;

    /// Channel statistics
    canalStatistics m_statistics;

    /// Connection data for the statistics datagrams
    ConnectionStats m_connStats;

    /// Event to indicate that there is an event to send
#ifdef WIN32
    HANDLE m_hEventSend;
#else
    sem_t m_hEventSend;
#endif

    /*!
        Pointer to arbitrary user data object
    */
    void* m_pdata = nullptr;

    ///////////////////////////////////////////////////////////////////////////
    ///                       Used by TCP/IP client thread
    //////////////////////////////////////////////////////////////////////////

    /// millisecond timestamp since last client activity (used for receive loop)
    uint32_t m_clientActivity = 0;

    /// Session id
    std::string m_sid;

    /*!
        Weak reference to the selected user. The user registry owns the user,
        so deleting the registry entry invalidates connected clients safely.
    */
    std::weak_ptr<CUserItem> m_userItem;
};

// ----------------------------------------------------------------------------

/*!
    @brief Client list class representing a collection of connected clients in
   the system.

    The CClientList class provides methods to add, remove, and retrieve clients
    based on their ID, ordinal, or GUID. It also allows querying the current
    number of connected clients and retrieving all interfaces as a string.
*/

class CClientList {

    // Maximum size of the client main receive queue
    static const uint32_t CLIENT_MAIN_RECEIVE_QUEUE_MAX_SIZE = 1000000;

  public:
    /// Constructor
    CClientList();

    /// Destructor
    virtual ~CClientList();

    /*!
        Find a free client id
        pid Pointer to uint16_t that return free id.
        @return True if id could be found
    */
    bool findFreeId(uint16_t* pid);

    /*!
        Add a client to the list
        @param pClientItem Client to add
        @param id Normally not used but can be used to set a specific id
        @return true om success.
    */
    bool addClient(CClientItem* pClientItem, uint32_t id = 0);

    /*!
        Add a client to the list using set GUID
        @param pClientItem Client to add
        @param guid The guid that is used for the client. Two least
        significant bytes will be set to zero.
        @return true om success.
    */
    bool addClient(CClientItem* pClientItem, cguid& guid);

    /*!
        Remove a client from the list
        @param pClientItem Pointer to client item
        @return true on success
    */
    bool removeClient(CClientItem* pClientItem);

    /*!
        Remove all clinets
        @return true on success
    */
    bool removeAllClients(void);

    /*!
        Get client form client id
        @param id Numeric id for the client
        @return A pointer to a clientitem on success or NULL on failure.
    */
    const CClientItem* getClientFromId(uint16_t id);

    /*!
        Get client form ordinal
        @param id Numeric ordinal for the client
        @return A pointer to a clientitem on success or NULL on failure.
    */
    const CClientItem* getClientFromOrdinal(uint16_t ordinal);

    /*!
        Get Client from GUID
        @param guid Guid for the client
        @return A pointer to a cientitem on success or NULL on failure.
    */
    const CClientItem* getClientFromGUID(cguid& guid);

    /*!
        Get client item from connection.
        @param connectionId The ID of the connection.
        @return Pointer to the client item, or nullptr if not found.
    */
    const CClientItem* getClientFromConnection(
      const struct mg_connection* pConnection);

    /*!
        Get current number of clients

        @return Current number of client.
    */
    size_t getClientCount(void) { return m_itemList.size(); };

    /*!
        Get all interfaces as string
        @return List of all interfaces
    */
    std::string getAllClientsAsString(void);

    /*!
        Get a client from it's ordinal
        @param n Ordinal for client in list
        @param client [out] Client data on string form
        @return true on success
    */
    bool getClient(uint16_t n, std::string& client);

    /*!
      Send event to client
      @param pClientItem Pointer to clientitem that should receive event.
      @param pEvent Event that should be sent.
      @return True on success, false on failure.
    */
    bool sendEventToClient(CClientItem* pClientItem, vscpEvent* pEvent);

    /*!
        Send event to client identified by GUID
        @param destguid GUID of the destination client
        @param pEvent Event that should be sent.
        @return True on success, false on failure.
    */
    bool sendEventToClient(cguid& destguid, vscpEvent* pEvent);

    /*!
        Send event to all clients
        @param pEvent VSCP event to send
        @param excludeID Event with this obid will be excluded. Set to zero
          if all events should be sent.
        @return true on success, false on failure
    */
    bool sendEventAllClients(vscpEvent* pEvent, uint32_t excludeID = 0);

    /*!
        Add an event to the client output queue if capacity is available.
        @param pEvent Heap-allocated event to enqueue; ownership transfers on
          success, including its payload. The caller must not access or delete
          it after successful enqueue.
        @return True if the event was queued
    */
    bool enqueueReceiveEvent(vscpEvent* pEvent);

    /// Get the client output queue size.
    size_t getMainReceiveQueueSize(void);

    /*!
        Get an event from the client main receive queue.
        @param remove Remove the event from the queue when true
        @return Queue-front event, or nullptr if the queue is empty
    */
    vscpEvent* getEventFromClientMainReceiveQueue(bool remove);

    /// Wait for an event on the client main receive queue.
    int waitForClientMainReceiveQueueEvent(uint32_t timeoutMs);

    /// Signal that the client main receive queue should be processed.
    void notifyClientMainReceiveQueueEvent(void);

    /// Install or clear a non-blocking notifier; it must not access this queue.
    void setMainReceiveQueueNotifier(std::function<void()> notifier);

    /*!
        Get the size of the client list
        @return Number of clients in the list
    */
    size_t size(void) { return m_itemList.size(); }

    /*!
        Clear the client main receive queue.
    */
    void clearClientMainReceiveQueue(void);

    /*!
        Lock the mutex for the client main receive queue.
    */
    void lockClientMainReceiveQueue(void);

    /*!
        Unlock the mutex for the client main receive queue.
    */
    void unlockClientMainReceiveQueue(void);

    /*!
        waitEventInMainReceiveQueue

        @param timeoutMs Maximum time to wait for an event in milliseconds.
        @return True if there is an event waiting in the main receive queue,
       false otherwise (timeout or error).
    */
    bool waitEventInMainReceiveQueue(uint32_t timeoutMs);

    /*!
        Lock the mutex for the client item list.
    */
    void lockClientItemList(void) {  pthread_mutex_lock(&m_mutexClientItemList); };

    /*!
        Unlock the mutex for the client item list.
    */
    void unlockClientItemList(void) {  pthread_mutex_unlock(&m_mutexClientItemList); };

    /*!
        Get the list of client items.
        @return Reference to the deque containing client items.
    */
    std::deque<CClientItem*>& getItemList(void) { return m_itemList; }  

  private:
    // *********************************************************************
    //                         CLIENT OUTPUT QUEUE
    // *********************************************************************

    /*!
       Semaphore that indicates that there is an event in the client main
       receive queue.
     */
#ifdef WIN32
    HANDLE m_semClientMainReceiveQueue;
#else
    sem_t m_semClientMainReceiveQueue;
#endif

    /*!
        Mutex for the client main receive queue
     */
    pthread_mutex_t m_mutex_ClientMainReceiveQueue;

    std::function<void()> m_mainReceiveQueueNotifier;

    /*!
        Semaphore that is signaled when workerthread
        have send an incoming event that should go to
        all clients
    */
#ifdef WIN32
    HANDLE m_semSentToAllClients;
#else
    sem_t m_semSentToAllClients;
#endif

    /*!
        Receive queue

        All events received by clients are placed in this queue before being
        processed. Events are consumed by the server but also they are
        distributed to the appropriate clients.
     */
    std::deque<vscpEvent*> m_clientMainReceiveQueue;

    // *********************************************************************
    //                         CLIENT ITEM LIST
    // *********************************************************************

    // List with clients
    std::deque<CClientItem*> m_itemList;

    // Mutex that protect the list
    pthread_mutex_t m_mutexClientItemList;
};

#endif // !defined(CLIENTLIST_H__B0190EE5_E0E8_497F_92A0_A8616296AF3E__INCLUDED_)
