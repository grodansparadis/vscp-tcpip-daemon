// ControlObject.h: interface for the CControlObject class.
//
// This file is part of the VSCP (https://www.vscp.org)
//
// Copyright (C) 2000-2026 Ake Hedman and contributors, the VSCP Project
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
    @file controlobject.h
    @brief Interface for the CControlObject class.

    This file contains the definition of the CControlObject class, which
    manages the main control logic in the VSCP daemon.

    @author Ake Hedman and contributors, the VSCP project
    @date 2000-2026
    @version 1.0
    @copyright Copyright (C) 2000-2026 Ake Hedman and contributors, the VSCP
   project
    @license MIT License
*/

#if !defined(CONTROLOBJECT_H__INCLUDED_)
#define CONTROLOBJECT_H__INCLUDED_

#include "clientlist.h"
#include "devicelist.h"
#include "interfacelist.h"
#include "securemem.h"
#include "tcpipsrv.h"
#include "userlist.h"
#include "vscp-stats-udp.h"
#include "vscp_database.h"
#include <vscp.h>

#include <atomic>
#include <algorithm>
#include <map>
#include <set>

#include <mustache.hpp>
#include <nlohmann/json.hpp> // Needs C++11  -std=c++11
#include <sqlite3.h>

#include "spdlog/sinks/rotating_file_sink.h"
#include "spdlog/spdlog.h"

// https://github.com/nlohmann/json
using json = nlohmann::json;

using namespace kainjow::mustache;

// Needed on Linux
#ifndef VSCPMIN
#define VSCPMIN(X, Y) ((X) < (Y) ? (X) : (Y))
#endif

#ifndef VSCPMAX
#define VSCPMAX(a, b) std::max((a), (b))
#endif

#define VSCP_MAX_DEVICES 1024 // abs. max. is 0xffff

// Forward declarations
class TCPListenThread;

// TTL     Scope
// ----------------------------------------------------------------------
// 0       Restricted to the same host.Won't be output by any interface.
// 1       Restricted to the same subnet.Won't be forwarded by a router.
// <32     Restricted to the same site, organization or department.
// <64     Restricted to the same region.
// <128    Restricted to the same continent.
// <255    Unrestricted in scope.Global.
#define IP_MULTICAST_DEFAULT_TTL 1

// Needed on Linux
#ifndef VSCPMIN
#define VSCPMIN(X, Y) ((X) < (Y) ? (X) : (Y))
#endif

#ifndef VSCPMAX
#define VSCPMAX(a, b) std::max((a), (b))
#endif

#define MAX_ITEMS_RECEIVE_QUEUE        1021
#define MAX_ITEMS_SEND_QUEUE           1021
#define MAX_ITEMS_CLIENT_RECEIVE_QUEUE 8192

// VSCP daemon defines from vscp.h
#define VSCP_MAX_CLIENTS 4096 // abs. max. is 0xffff
#define VSCP_MAX_DEVICES 1024 // abs. max. is 0xffff

/*!
    This is the class that does the main work in the daemon.
*/

class CControlObject {
  public:
    // Will quit if set to true
    // Atomic: set from signal handler / other threads, read in main loop
    std::atomic<bool> m_bQuit;

    /*!
        Constructor
     */
    CControlObject(void);

    /*!
        Destructor
     */
    virtual ~CControlObject(void);

    /*!
        Generate a random session key from a string key
        @param pKey Null terminated string key (max 255 characters)
        @param psid Reference to string that will receive the sid
     */
    bool generateSessionId(const char* pKey, std::string &psid);

    /*!
        Get server capabilities (64-bit array)
        @param pCapability Pointer to 64 bit capabilities array
        @return True on success.
     */
    bool getVscpCapabilities(uint8_t* pCapability);

    /*!
        General initialisation
     */
    bool init(std::string& strcfgfile, std::string& rootFolder);

    /*!
        Make the default logger log as the configuration says: console,
        rotating file, syslog and UDP. init() calls it when the
        configuration has been read.
        A sink that can't be opened is skipped with an error message.
     */
    void setupLogging(void);

    /*!
        Clean up used resources
     */
    bool cleanup(void);

    /*!
        The main worker thread
     */
    bool run(void);

    /*!
        Start worker threads for devices
        @return true on success
     */
    bool startDeviceWorkerThreads(void);

    /*!
        Stop worker threads for devices
        @return true on success
     */
    bool stopDeviceWorkerThreads(void);

    /*!
        Starting daemon worker thread
        @return true on success
     */
    bool startDaemonWorkerThread(void);

    /*!
        Stop daemon worker thread
        @return true on success
     */
    bool stopDaemonWorkerThread(void);

    /*!
        Starting TCP/IP worker thread
        @return true on success
     */
    bool startTcpipWorkerThread(void);

    /*!
        Stop the TCP/IP worker thread
        @return true on success
     */
    bool stopTcpipWorkerThread(void);

    /*!
        Starting Client worker thread
        @return true on success
     */
    bool startClientMsgWorkerThread(void);

    /*!
        Stop Client worker thread
        @return true on success
     */
    bool stopClientMsgWorkerThread(void);

    /*!
        Add a new client to the client list

        @param Pointer to client that should be added.
        @param Normally not used but can be used to set a special
        client id.
        @return True on success.
    */
    bool addClient(CClientItem* pClientItem,
                   uint16_t id = CClientItem::CLIENT_ID_NONE);

    /*!
        Add a new client to the client list using GUID.

        This add client method is for drivers that specify a
        full GUID (two lsb nilled).

        @param Pointer to client that should be added.
        @param guid The guid that is used for the client. Two least
        significant bytes will be set to zero.
        @return True on success.
     */
    bool addClient(CClientItem* pClientItem, cguid& guid);

    /*!
        Add a known node
        @param guid Real GUID for node
        @param name Symbolic name for node.
    */
    void addKnownNode(cguid& guid, cguid& ifguid, std::string& name);

    /*!
        Record the GUID of an event in the discovery table of the main
        database (maindb) if it is new. Called for every event the daemon
        distributes.
        @param pev Event
    */
    void discovery(const vscpEvent* pev);

    /// Class token ("CLASS1.MEASUREMENT") from the class/type database
    std::string getTokenFromClassId(uint16_t id)
    {
        auto it = m_map_class_id2Token.find(id);
        return (m_map_class_id2Token.end() == it) ? std::string() : it->second;
    }

    /// Type token ("TEMPERATURE") from the class/type database
    std::string getTokenFromTypeId(uint16_t cid, uint16_t tid)
    {
        auto it = m_map_type_id2Token.find(((uint32_t) cid << 16) + tid);
        return (m_map_type_id2Token.end() == it) ? std::string() : it->second;
    }

    /*!
        Get the GUID of the control object.
        @return The GUID of the control object.
    */
    cguid getGUID(void) const { return m_guid; }

    /*!
        Get device address for primary ehernet adapter

        @param guid class
     */
    bool getGuidFromMacAddress(cguid& guid);

    /*!
        Get the first IP address computer is known under and convert it to a
       GUID.

        @param pGUID Pointer to GUID class
     */
    bool getGuidFromIPAddress(cguid& guid);

    /*!
        Read configuration data
        @param strcfgfile path to configuration file.
        @return Returns true on success false on failure.
     */
    bool readConfiguration(const std::string& strcfgfile);

    /*!
     * Check if a driver name is free to us
     *
     * @param drvname Name of driver to check.
     * @return true if 'drvname' is not used
     */
    bool checkIfDriverNameFreeToUse(std::string& drvname)
    {
        return (m_driverNameSet.find("drvname") == m_driverNameSet.end());
    }

    /*!
     * Get the system key
     *
     * @param pKey Buffer that will get 32-byte key. Can be NULL in which
     *              case the key is not copied to the param.
     * @return Pointer to the 32 byte key
     */
    uint8_t* getSystemKey(uint8_t* pKey);

    /*!
     * Get the configured 32-byte binary protocol HMAC key.
     *
     * @param pKey Optional buffer that receives a copy of the key.
     * @return Pointer to the 32-byte key.
     */
    uint8_t* getHmacKey(uint8_t* pKey);

    /*!
     * Check whether a binary protocol HMAC key was successfully configured.
     */
    bool hasHmacKey() const { return m_hasHmacKey; }

    /*!
     * Get MD5 of system key (vscptoken)
     *
     * @param Reference to string that will receive the MD5 of the key.
     */
    void getSystemKeyMD5(std::string& strKey);

    /*!
     * Create the folder structure that the VSCP daemon is expecting
     * https://www.vscp.org/docs/vscpd/doku.php?id=files_and_directory_structure
     */
    bool createFolderStructure(void);

    /*!
        Send an event to a specific client.
        @param pClientItem Pointer to the client item to send the event to.
        @param pev Pointer to the event to send.
        @return True on success, false on failure.
    */
    bool
    sendEvent(CClientItem* pClientItem, vscpEvent* pev);

    /*!
        Send an extended event to a specific client.
        @param pClientItem Pointer to the client item to send the event to.
        @param pex Pointer to the extended event to send.
        @return True on success, false on failure.
    */
    bool
    sendEvent(CClientItem* pClientItem, vscpEventEx* pex);

    /*!
        Perform automation tasks for the given client.
        @param pClientItem Client for which to perform automation.
        @return True on success, false on failure.
    */
    bool doAutomation(CClientItem* pClientItem);

    

    //**************************************************************************
    //                            Getters and setters
    //**************************************************************************

    /*!
        Get client list
        @return Reference to the map of client items.
    */
    CClientList& getClientList() { return m_clientList; };

    uint32_t getMaxItemsInClientReceiveQueue(void) const
    {
        return m_maxItemsInClientReceiveQueue;
    }

   

    /*!
        Add a client item to the client list.
        @param pClientItem Pointer to the client item to add.
    */
    void addClientItem(CClientItem* pClientItem);

    /*!
        Remove a client item from the client list.
        @param pClientItem Pointer to the client item to remove.
    */
    void removeClientItem(CClientItem* pClientItem);

    /*!
        Get the user list.
        @return Reference to the user list.
    */
    CUserList& getUserList() { return m_userList; }
    const CUserList& getUserList() const { return m_userList; }

    /*!
        Stop the client worker thread.
    */
    void setclientWorkerThreadQuit() { m_bQuit_clientMsgWorkerThread = true; }

    /*!
        Should clientWorkerThread quit.
        @return True if the clientWorkerThread should quit, false otherwise.
    */
    bool shouldClientWorkerThreadQuit() const
    {
        return m_bQuit_clientMsgWorkerThread;
    }

    /*!
        Get the TCP/IP server object.
        @return Reference to the TCP/IP server object.
    */
    CTcpipSrv& getTcpipSrv() { return m_tcpipSrv; }

    /*!
        Statistics sent over UDP on connect and disconnect. Disabled (no
        collector) unless the -u command line switch is given.
    */
    CStatsUdp m_statsUdp;


  private:
    // This is the root folder for the VSCP daemon, it will look for
    // the configuration database here
    std::string m_rootFolder;

    // Set to true of the clientWorkerThread should terminate
    bool m_bQuit_clientMsgWorkerThread;

    //**************************************************************************
    //                                 Security
    //**************************************************************************

    // Password is MD5 hash over "username:domain:password"
    //std::string m_admin_user; // Defaults to "admin"
    //std::string m_admin_password;
    // Default password salt;key
    // E2D453EF99FB3FCD19E67876554A8C27;A4A86F7D7E119BA3F0CD06881E371B989B33B6D606A863B633EF529D64544F8E
    //std::string m_admin_allowfrom; // Remotes allowed to connect from as admin.
                                   // Defaults to ""
    /*!
        VSCP token. Kept in locked memory that is wiped on release.
    */
    secure_string m_vscptoken;

    /*!
        Decoded system key bytes, zero-padded to 32 bytes. Kept in locked
        memory that is wiped on release.
    */
    secure_string m_systemKey;

    /*!
        Decoded HMAC key bytes. Always 32 bytes. Kept in locked memory that is
        wiped on release.
    */
    secure_string m_hmacKey;
    bool m_hasHmacKey = false;

    /*!
        User to run as for Unix
        if not ""
    */
    std::string m_runAsUser;

    /*!
        Name of this server
     */
    std::string m_strServerName;

    /*!
        Server GUID
        This is the GUID for the server. The server GUID should have
        the least significant two bytes set to zero so they can be used
        for interfaces.
    */
    cguid m_guid;

    //**************************************************************************
    //                            Communication
    //**************************************************************************

    /////////////////////////////////////////////////////////
    //                      TCP/IP server
    /////////////////////////////////////////////////////////

    /*!
        The TCP/IP server object for handling tcp/ip connections.
    */
    CTcpipSrv m_tcpipSrv;

    /*!
        The TCP/IP worker thread for handling tcp/ip connections.
    */
    pthread_t m_tcpipWorkerThread;

    //**************************************************************************
    //                                DATABASE
    //**************************************************************************

    /*!
        Path to class/type definition database
    */
    std::string m_pathClassTypeDefinitionDb;

    std::map<uint16_t, std::string>
      m_map_class_id2Token; // vscp_class -> class_token
    std::map<std::string, uint16_t>
      m_map_class_token2Id; // class_token -> vscp_class

    std::map<uint32_t, std::string>
      m_map_type_id2Token; // ((vscp_class << 16) + vscp_type) -> type_token
    std::map<std::string, uint32_t>
      m_map_type_token2Id; // type_token -> ((vscp_class << 16) + vscp_type)

    /*!
        Path to the main database (maindb, holds the discovery table).
        Shared with the VSCP MQTT daemon. Set empty to disable discovery.
    */
    std::string m_pathMainDb;

    /// The main database and the known (discovered) nodes
    CVscpDatabase m_vscpdb;

    //**************************************************************************
    //                            LOGGER (SPDLOG)
    //**************************************************************************

    bool m_bEnableFileLog;
    spdlog::level::level_enum m_fileLogLevel;
    std::string m_fileLogPattern;
    std::string m_path_to_log_file;
    uint32_t m_max_log_size;
    uint16_t m_max_log_files;

    bool m_bEnableConsoleLog;
    spdlog::level::level_enum m_consoleLogLevel;
    std::string m_consoleLogPattern;

    bool m_bEnableSysLog;
    spdlog::level::level_enum m_sysLogLevel;
    std::string m_sysLogIdent;

    bool m_bEnableUdpLog;
    spdlog::level::level_enum m_udpLogLevel;
    std::string m_udpLogPattern;
    std::string m_udpLogHost;
    uint16_t m_udpLogPort;

    //**************************************************************************
    //                                 DRIVERS
    //*************************************************************************

    // The list with available devices.
    CDeviceList m_deviceList;
    pthread_mutex_t m_mutex_DeviceList;

    // This set holds driver names.
    // Returns true for an active driver
    // A driver can only be loaded if it have an unique name.

    std::set<std::string> m_driverNameSet;

    std::map<std::string, CDeviceItem> m_driverNameDeviceMap;

    // Mutex for device queue
    pthread_mutex_t m_mutex_deviceList;

    // Automation Object
    // CAutomation m_automation;

    /// @brief Username for drivers (CClientItem)
    std::string m_driverUsername;

    /// @brief Password for drivers (CClientItem). Kept in locked memory.
    secure_string m_driverPassword;

    //**************************************************************************
    //                                CLIENTS
    //**************************************************************************

    // The list with active clients. (protecting mutex in CClientList object)
    CClientList m_clientList;

    // map connection to clientitem
    std::map<struct mg_connection*, CClientItem*> m_connectionClientItemMap;

    //**************************************************************************
    //                                USERS
    //**************************************************************************

    // The list of users allowed to connect
    CUserList m_userList; 

    // *************************************************************************
    //                      Output queue for clients
    // *************************************************************************

    /*!
        Maximum number of items in receive queue for clients (ClientBufferSize)
     */
    uint32_t m_maxItemsInClientReceiveQueue;

    //**************************************************************************
    //                          Threads
    //**************************************************************************

    /*!
        controlobject device thread
     */
    pthread_t m_clientMsgWorkerThread;

    /*!
        The server thread for the VSCP daemon
     */
    // daemonWorkerObj *m_pdaemonWorkerObj;
    // pthread_t m_pdaemonWorkerThread;
};

#endif // !defined(CONTROLOBJECT_H__7D80016B_5EFD_40D5_94E3_6FD9C324CC7B__INCLUDED_)
