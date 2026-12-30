// ControlObject.cpp: implementation of the CControlObject class.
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

// CControlObject: the daemon itself. It reads the configuration, sets up
// logging, changes to the configured user, finds the GUID, opens the
// databases, and runs the TCP/IP server thread (which also moves events
// between clients and drivers) and the driver threads until it is told to
// stop.
//

#define _POSIX

#include <controlobject.h>

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#ifdef __linux__
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/sockios.h>
#endif
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_arp.h>
#ifdef __APPLE__
#include <net/if_dl.h>
#include <net/if_types.h>
#endif
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <grp.h>
#include <pwd.h>
#include <sys/ioctl.h>
#include <sys/msg.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#endif
#ifdef WITH_SYSTEMD
#include <systemd/sd-daemon.h>
#endif

#include <algorithm>
#include <cctype>
#include <chrono>
#include <deque>
#include <fstream>
#include <initializer_list>
#include <list>
#include <map>
#include <set>
#include <vector>
#include <string>
#include <thread>

#include "version.h"

extern "C" {
#include "mongoose.h"
}

#include <sodium.h>

#include <nlohmann/json.hpp>

#ifdef WIN32
#include "syslog.h"
#endif

#include "spdlog/sinks/basic_file_sink.h"
#include "spdlog/sinks/rotating_file_sink.h"
#include "spdlog/sinks/stdout_color_sinks.h"
#include "spdlog/sinks/udp_sink.h"
#include "spdlog/spdlog.h"

#include <filesystem>
#ifndef WIN32
#include <syslog.h> // for LOG_ERR and other syslog constants
#endif
#ifdef __linux__
#include "spdlog/sinks/syslog_sink.h"
#endif

#include <vscp-aes.h>

#include <canal-macro.h>
#include <configfile.h>
#include <crc.h>
#include <devicelist.h>
#include <devicethread.h>
#include <guid.h>
#include <randpassword.h>
#include <vscp.h>
#include <vscpd_caps.h>
#include <vscpdb.h>
#include <vscphelper.h>
#include <vscpmd5.h>

#define UNUSED(x) (void)(x)
void
foo(const int i)
{
    UNUSED(i);
}

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

using json = nlohmann::json;

// Prototypes
void
createFolderStuct(std::string& rootFolder); // from vscpd.cpp

void*
clientMsgWorkerThread(void* userdata); // this

void*
tcpipWorkerThread(void* pdata); // tcpipsrv.cpp

// static void
// tcpip_event_handler(struct mg_connection* conn, int ev, void* ev_data);

///////////////////////////////////////////////////////////////////////////////
// log_to_spdlog
//
// Mongoose logs one character at a time: collect a line, then log it with
// spdlog at the matching level.
//

static void
log_to_spdlog(char ch, void* param)
{
    (void)param;
    static thread_local std::string line;

    if (ch != '\n') {
        line.push_back(ch);
        return;
    }

    if (!line.empty() && line.back() == '\r')
        line.pop_back();

    // Default Mongoose format: "<time> <level> <file>:<line>:<func> <message>"
    // Level is a single digit: 1=error 2=info 3=debug 4=verbose
    spdlog::level::level_enum lvl = spdlog::level::info;
    std::string msg               = line;

    size_t p1 = line.find(' ');
    if (p1 != std::string::npos && p1 + 1 < line.size()) {
        switch (line[p1 + 1]) {
            case '1':
                lvl = spdlog::level::err;
                break;
            case '2':
                lvl = spdlog::level::info;
                break;
            case '3':
                lvl = spdlog::level::debug;
                break;
            case '4':
                lvl = spdlog::level::trace;
                break;
        }
        // Skip "<time> <level> <file:line:func> " to keep just the message
        size_t p2 = line.find(' ', p1 + 1); // after level
        size_t p3 = (p2 == std::string::npos)
                      ? p2
                      : line.find(' ', p2 + 1); // after file:line:func
        if (p3 != std::string::npos)
            msg = line.substr(p3 + 1);
    }

    spdlog::log(lvl, "[mg] {}", msg);
    line.clear();
}

// Send Mongoose's log to spdlog
void
init_mongoose_logging()
{
    mg_log_set_fn(log_to_spdlog, nullptr);
    mg_log_set(
      MG_LL_DEBUG); // Mongoose's own filter, spdlog filters again after
}

// ----------------------------------------------------------------------------

//////////////////////////////////////////////////////////////////////
// Construction/Destruction
//////////////////////////////////////////////////////////////////////

CControlObject::CControlObject()
{
    // Open syslog

    spdlog::debug("Starting the vscpd daemon");

    m_bQuit = false; // true  for app termination
    m_bQuit_clientMsgWorkerThread =
      false; // true for clientWorkerThread termination

    if (0 != pthread_mutex_init(&m_mutex_DeviceList, NULL)) {
        spdlog::error("Unable to init m_mutex_DeviceList");
        return;
    }

    m_rootFolder = "/var/lib/vscp/vscpd/";

    // Databases shared with the VSCP MQTT daemon
    m_pathClassTypeDefinitionDb = VSCP_DEFAULT_CLASSTYPE_DB;
    m_pathMainDb                = VSCP_DEFAULT_MAIN_DB;

    // Default admin user credentials
    m_vscptoken.reserve(SECURE_STRING_MIN_CAPACITY);
    m_driverPassword.reserve(SECURE_STRING_MIN_CAPACITY);
    m_vscptoken = "Carpe diem quam minimum credula postero";
    m_systemKey.assign(32, '\0');
    m_hmacKey.assign(32, '\0');
    vscp_hexStr2ByteArray(reinterpret_cast<uint8_t*>(m_systemKey.data()),
                          32,
                          "A4A86F7D7E119BA3F0CD06881E371B989B"
                          "33B6D606A863B633EF529D64544F8E");

    // m_automation.setControlObject(this);
    m_maxItemsInClientReceiveQueue = MAX_ITEMS_CLIENT_RECEIVE_QUEUE;

    // Nill the GUID
    m_guid.clear();

    // Share the control object with the TCP/IP server instance
    m_tcpipSrv.setControlObjectPointer(this);

    // Logging defaults
    m_bEnableFileLog   = false;
    m_fileLogLevel     = spdlog::level::info;
    m_fileLogPattern   = "[vscpd] [%^%l%$] %v";
    m_path_to_log_file = "/var/log/vscp/vscpd.log"; // Directory is created
                                                    // automatically if missing
    m_max_log_size  = 5242880;
    m_max_log_files = 7;

    m_bEnableConsoleLog = true;
    m_consoleLogLevel   = spdlog::level::info;
    m_consoleLogPattern = "[vscpd] [%^%l%$] %v";

    m_bEnableSysLog = false;
    m_sysLogLevel   = spdlog::level::info;
    m_sysLogIdent   = "vscpd";

    m_bEnableUdpLog = false;
    m_udpLogHost    = "127.0.0.1";
    m_udpLogPort    = 9999;
    m_udpLogLevel   = spdlog::level::info;
    m_udpLogPattern = "[%Y-%m-%d %H:%M:%S.%e] [%l] %v";

    // Init. web server subsystem - All features enabled
    // ssl mt locks will we initiated here for openssl 1.0
    // if (0 == mg_init_library(MG_ENABLE_IPV6)) {
    //     spdlog::error( "Failed to initialize webserver subsystem.");
    // }

    // Initialize the CRC
    crcInit();
}

///////////////////////////////////////////////////////////////////////////////
// Destructor
//

CControlObject::~CControlObject()
{

    spdlog::debug("Cleaning up");

    if (0 != pthread_mutex_destroy(&m_mutex_DeviceList)) {
        spdlog::error("Unable to destroy m_mutex_DeviceList");
        return;
    }

    spdlog::debug("Terminating the vscpd daemon");

    // Close syslog
}

/////////////////////////////////////////////////////////////////////////////
// init
//

bool
CControlObject::init(std::string& strcfgfile, std::string& rootFolder)
{
    std::string str;

    // Sodium init
    if (sodium_init() < 0) { // call once at startup
        std::fprintf(stderr, "libsodium init failed\n");
        return false;
    }

    // Save root folder for later use.
    m_rootFolder = rootFolder;

    // Root folder must exist
    if (!vscp_fileExists(m_rootFolder.c_str())) {
        spdlog::error("The specified rootfolder does not exist ({}).",
                      m_rootFolder.c_str());
        return false;
    }

    // Change locale to get the correct decimal point "."
    setlocale(LC_NUMERIC, "C");

    // A configuration file must be available
    if (!vscp_fileExists(strcfgfile.c_str())) {
        spdlog::error("No configuration file. Can't initialize!. Path={}",
                      strcfgfile);
        return false;
    }

    ////////////////////////////////////////////////////////////////////////////
    //                        Read JSON configuration
    ////////////////////////////////////////////////////////////////////////////

    // Read JSON configuration

    spdlog::debug("Reading configuration file");

    // Read JSON configuration
    try {
        if (!readConfiguration(strcfgfile)) {
            spdlog::error(
              "Unable to open/parse configuration file. Can't initialize! "
              "Path ={}",
              strcfgfile.c_str());
            return false;
        }
    }
    catch (...) {
        spdlog::error("Exception when reading configuration file");
        return FALSE;
    }

    // Use spdlog also for mongoose
    init_mongoose_logging();

#ifndef WIN32
    if (m_runAsUser.length()) {
        // A failure stops the start: going on would run the daemon with the
        // privileges it was configured to give up
        struct passwd* pw;
        if (NULL == (pw = getpwnam(m_runAsUser.c_str()))) {
            spdlog::critical("Unknown user {} (runasuser).", m_runAsUser);
            return FALSE;
        }
        // Already that user (systemd User=): nothing to change. Otherwise
        // root's supplementary groups are replaced by the user's first.
        if (getuid() != pw->pw_uid || geteuid() != pw->pw_uid) {
            if (initgroups(pw->pw_name, pw->pw_gid) != 0) {
                spdlog::critical("initgroups() for user {} failed. [{}]", m_runAsUser, strerror(errno));
                return FALSE;
            }
            if (setgid(pw->pw_gid) != 0) {
                spdlog::critical("setgid() failed. [{}]", strerror(errno));
                return FALSE;
            }
            if (setuid(pw->pw_uid) != 0) {
                spdlog::critical("setuid() failed. [{}]", strerror(errno));
                return FALSE;
            }
        }
    }
#ifdef __linux__
    // Changing credentials resets the dumpable flag set in main().
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
#endif

    // Log as configured from here on. After the user change, so the log
    // file is created by the user the daemon runs as.
    setupLogging();

    spdlog::debug("Using configuration file: {}", strcfgfile);

    //==========================================================================
    //                           Add driver user
    //==========================================================================

    // Generate username and password for drivers
    char buf[128];
    randPassword pw(4);

    // Level II Driver Username
    memset(buf, 0, sizeof(buf));
    pw.generatePassword(32, buf);
    m_driverUsername = "drv_";
    m_driverUsername += std::string(buf);

    // Level II Driver Password (can't contain ";" character)
    memset(buf, 0, sizeof(buf));
    pw.generatePassword(32, buf);
    m_driverPassword = buf;
    sodium_memzero(buf, sizeof(buf));

    std::string drvhash;
    // vscp_makePasswordHash(drvhash, std::string(buf));

    m_userList.addUser(m_driverUsername,
                       drvhash,                     // salt;hash
                       "System added driver user.", // full name
                       "System added driver user.", // note
                       nullptr,                     // Pointer to filter
                       "driver",                    // user rights
                       "+127.0.0.0/24",             // Only local
                       "*:*",                       // All events
                       0);

    // Get GUID
    if (m_guid.isNULL()) {
        getGuidFromIPAddress(m_guid);
        // if (!getGuidFromMacAddress(m_guid)) {
        //     // We failed to create GUID from MAC address use
        //     // 'localhost' IP instead as the base.
        //     getGuidFromIPAddress(m_guid);
        // }
    }

    // If no server name set construct one
    if (0 == m_strServerName.length()) {
        m_strServerName = "VSCP Server @ ";
        std::string strguid;
        m_guid.toString(strguid);
        m_strServerName += std::string(strguid);
    }

    // Databases (after the user change, so a new main database belongs to
    // the user the daemon runs as). Neither is required to run.
    CVscpDatabase::loadClassTypes(m_pathClassTypeDefinitionDb,
                                  m_map_class_id2Token,
                                  m_map_class_token2Id,
                                  m_map_type_id2Token,
                                  m_map_type_token2Id);
    m_vscpdb.openMainDb(m_pathMainDb,
                        m_guid.getAsString(),
                        "local-vscp-daemon",
                        "The local VSCP daemon (vscpd)");

    str = "VSCP Server started - ";
    str += VSCPD_DISPLAY_VERSION;
    str += " - ";
    str += VSCPD_COPYRIGHT;
    spdlog::info("{}", str.c_str());

    // Start daemon internal client worker thread
    try {
        startClientMsgWorkerThread();
    }
    catch (...) {
        spdlog::error("Exception when starting message worker thread");
        return FALSE;
    }

    // Start TCP/IP server
    try {
        startTcpipWorkerThread();
    }
    catch (...) {
        spdlog::error("Exception when starting tcp/ip server");
        return FALSE;
    }

    // Load drivers
    try {
        startDeviceWorkerThreads();
    }
    catch (...) {
        spdlog::error("Exception when loading drivers");
        return FALSE;
    }

    return true;
}

/////////////////////////////////////////////////////////////////////////////
// run - Program main loop
//
// Most work is done in the threads at the moment
//

bool
CControlObject::run(void)
{
    std::deque<CClientItem*>::iterator nodeClient;

    // We need to create a clientItem for internal use and add it to the
    // client list
    CClientItem* pClientItem = new CClientItem;
    if (NULL == pClientItem) {
        spdlog::error("Unable to allocate Client item, Ending.");
        return false;
    }

    // This is an active client
    pClientItem->setOpen(true);
    pClientItem->setInterfaceGUID(m_guid);
    pClientItem->setInterfaceType(
      CClientItem::CLIENT_ITEM_INTERFACE_TYPE_CLIENT_INTERNAL);
    pClientItem->setDeviceName("Internal Server Client");

    // Add the client to the Client List (protected (mutex) in addClient)
    if (!m_clientList.addClient(pClientItem, CClientItem::CLIENT_ID_INTERNAL)) {
        // Failed to add client
        spdlog::error("ControlObject: Failed to add internal client.");
        delete pClientItem;
        return false;
    }

    spdlog::debug("Entering main loop");

#ifdef WITH_SYSTEMD
    sd_notify(0, "READY=1");
#endif

    //-------------------------------------------------------------------------
    //                            MAIN - LOOP
    //-------------------------------------------------------------------------

    struct timespec now, old_now;
    timespec_get(&old_now, TIME_UTC);
    old_now.tv_sec -= 60; // Do firts send right away

    while (!m_bQuit) {

        timespec_get(&now, TIME_UTC);

        // We send heartbeat every minute
        if ((now.tv_sec - old_now.tv_sec) > 60) {

            // Save time
            timespec_get(&old_now, TIME_UTC);

            if (!doAutomation(pClientItem)) {
                spdlog::error("Failed to send automation events!");
            }
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(500));

    } // while

    // Remove messages in the client queues (protected inside removeClient)
    m_clientList.removeClient(pClientItem);

    // Clean up is called in main file

    spdlog::debug("Mainloop ending");

    return true;
}

///////////////////////////////////////////////////////////////////////////////
// setupLogging
//

void
CControlObject::setupLogging(void)
{
    std::vector<spdlog::sink_ptr> sinks;
    std::vector<std::string> errors;

    auto console_sink = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
    if (m_bEnableConsoleLog) {
        console_sink->set_level(m_consoleLogLevel);
        console_sink->set_pattern(m_consoleLogPattern);
    }
    else {
        console_sink->set_level(spdlog::level::off);
    }
    sinks.push_back(console_sink);

    if (m_bEnableFileLog && m_path_to_log_file.length()) {
        try {
            std::filesystem::path dir =
              std::filesystem::path(m_path_to_log_file).parent_path();
            if (!dir.empty()) {
                std::filesystem::create_directories(dir);
            }
        }
        catch (const std::exception& ex) {
            errors.push_back(fmt::format("Can't create the log folder: {}", ex.what()));
        }
        try {
            auto file_sink = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
              m_path_to_log_file, m_max_log_size, m_max_log_files);
            file_sink->set_level(m_fileLogLevel);
            file_sink->set_pattern(m_fileLogPattern);
            sinks.push_back(file_sink);
        }
        catch (const std::exception& ex) {
            errors.push_back(fmt::format("Can't open the log file {}: {}",
                                         m_path_to_log_file,
                                         ex.what()));
        }
    }

#ifdef __linux__
    if (m_bEnableSysLog) {
        try {
            auto syslog_sink = std::make_shared<spdlog::sinks::syslog_sink_mt>(
              m_sysLogIdent, LOG_PID, LOG_DAEMON, false);
            syslog_sink->set_level(m_sysLogLevel);
            sinks.push_back(syslog_sink);
        }
        catch (const std::exception& ex) {
            errors.push_back(fmt::format("Can't open syslog: {}", ex.what()));
        }
    }
#endif

    if (m_bEnableUdpLog) {
        try {
            auto udp_sink = std::make_shared<spdlog::sinks::udp_sink_mt>(
              spdlog::sinks::udp_sink_config(m_udpLogHost, m_udpLogPort));
            udp_sink->set_level(m_udpLogLevel);
            udp_sink->set_pattern(m_udpLogPattern);
            sinks.push_back(udp_sink);
        }
        catch (const std::exception& ex) {
            errors.push_back(fmt::format("Can't log to UDP {}:{}: {}",
                                         m_udpLogHost,
                                         m_udpLogPort,
                                         ex.what()));
        }
    }

    auto logger = std::make_shared<spdlog::logger>("vscpd", sinks.begin(), sinks.end());
    logger->set_level(spdlog::level::trace);
    logger->flush_on(spdlog::level::warn);
    spdlog::drop("vscpd");
    spdlog::register_logger(logger);
    spdlog::set_default_logger(logger);

    for (const auto& err : errors) {
        spdlog::error("{}", err);
    }
    if (m_bEnableFileLog && (sinks.size() > 1)) {
        spdlog::info("Logging to {}", m_path_to_log_file);
    }
}

///////////////////////////////////////////////////////////////////////////////
// addClient
//
// Add a client to the control object's client list using an ID.
//

bool
CControlObject::addClient(CClientItem* pClientItem, uint16_t id)
{
    return m_clientList.addClient(pClientItem, id);
}

///////////////////////////////////////////////////////////////////////////////
// addClient
//
// Add a client to the control object's client list using a GUID.
//

bool
CControlObject::addClient(CClientItem* pClientItem, cguid& guid)
{
    return m_clientList.addClient(pClientItem, guid);
}

/////////////////////////////////////////////////////////////////////////////
// automation

bool
CControlObject::doAutomation(CClientItem* pClientItem)
{
    vscpEventEx ex{};
    memcpy(ex.GUID, m_guid.getGUID(), 16);

    // Send VSCP_CLASS1_INFORMATION,
    // Type=9/VSCP_TYPE_INFORMATION_NODE_HEARTBEAT
    ex.obid      = 0; // IMPORTANT Must be set by caller before event is sent
    ex.head      = 0;
    ex.timestamp = vscp_makeTimeStamp();
    vscp_setEventExToNow(&ex); // Set time to current time
    ex.vscp_class = VSCP_CLASS1_INFORMATION;
    ex.vscp_type  = VSCP_TYPE_INFORMATION_NODE_HEARTBEAT;
    ex.sizeData   = 3;

    ex.data[0] = 0; // index
    ex.data[1] = 0; // zone
    ex.data[2] = 0; // subzone

    if (!sendEvent(pClientItem, &ex)) {
        spdlog::error("Failed to send Class1 heartbeat");
    }

    // Send VSCP_CLASS2_INFORMATION,
    // Type=2/VSCP2_TYPE_INFORMATION_HEART_BEAT
    ex.obid      = 0; // IMPORTANT Must be set by caller before event is sent
    ex.head      = 0;
    ex.timestamp = vscp_makeTimeStamp();
    vscp_setEventExToNow(&ex); // Set time to current time
    ex.vscp_class = VSCP_CLASS2_INFORMATION;
    ex.vscp_type  = VSCP2_TYPE_INFORMATION_HEART_BEAT;
    ex.sizeData   = 64;

    memset(ex.data, 0, sizeof(ex.data));
    memcpy(ex.data,
           m_strServerName.c_str(),
           std::min((int)strlen(m_strServerName.c_str()), 64));

    if (!sendEvent(pClientItem, &ex)) {
        spdlog::error("Failed to send Class2 heartbeat");
    }

    // Send VSCP_CLASS1_PROTOCOL,
    // Type=1/VSCP_TYPE_PROTOCOL_SEGCTRL_HEARTBEAT
    ex.obid      = 0; // IMPORTANT Must be set by caller before event is sent
    ex.head      = 0;
    ex.timestamp = vscp_makeTimeStamp();
    vscp_setEventExToNow(&ex); // Set time to current time
    ex.vscp_class = VSCP_CLASS1_PROTOCOL;
    ex.vscp_type  = VSCP_TYPE_PROTOCOL_SEGCTRL_HEARTBEAT;
    ex.sizeData   = 5;

    time_t tnow;
    time(&tnow);
    uint32_t time32 = (uint32_t)tnow;

    ex.data[0] = 0; // 8 - bit crc for VSCP daemon GUID
    ex.data[1] = (uint8_t)((time32 >> 24) & 0xff); // Time since epoch MSB
    ex.data[2] = (uint8_t)((time32 >> 16) & 0xff);
    ex.data[3] = (uint8_t)((time32 >> 8) & 0xff);
    ex.data[4] = (uint8_t)((time32) & 0xff); // Time since epoch LSB

    if (!sendEvent(pClientItem, &ex)) {
        spdlog::error("Failed to send segment controller heartbeat");
    }

    // Send VSCP_CLASS2_PROTOCOL,
    // Type=20/VSCP2_TYPE_PROTOCOL_HIGH_END_SERVER_CAPS
    ex.obid      = 0; // IMPORTANT Must be set by caller before event is sent
    ex.head      = 0;
    ex.timestamp = vscp_makeTimeStamp();
    vscp_setEventExToNow(&ex); // Set time to current time
    ex.vscp_class = VSCP_CLASS2_PROTOCOL;
    ex.vscp_type  = VSCP2_TYPE_PROTOCOL_HIGH_END_SERVER_CAPS;

    // Fill in data
    memset(ex.data, 0, sizeof(ex.data));

    // GUID
    memcpy(ex.data + VSCP_CAPABILITY_OFFSET_GUID, m_guid.getGUID(), 16);

    // Server ip address
    cguid guid;
    if (getGuidFromIPAddress(guid)) {
        ex.data[VSCP_CAPABILITY_OFFSET_IP_ADDR]     = guid.getAt(8);
        ex.data[VSCP_CAPABILITY_OFFSET_IP_ADDR + 1] = guid.getAt(9);
        ex.data[VSCP_CAPABILITY_OFFSET_IP_ADDR + 2] = guid.getAt(10);
        ex.data[VSCP_CAPABILITY_OFFSET_IP_ADDR + 3] = guid.getAt(11);
    }

    // Server name
    memcpy(ex.data + VSCP_CAPABILITY_OFFSET_SRV_NAME,
           (const char*)m_strServerName.c_str(),
           std::min((int)strlen((const char*)m_strServerName.c_str()), 64));

    // Capabilities array
    getVscpCapabilities(ex.data);

    // non-standard ports
    // TODO

    ex.sizeData = 104;

    if (!sendEvent(pClientItem, &ex)) {
        spdlog::error("Failed to send high end server capabilities.");
    }

    return true;
}

/////////////////////////////////////////////////////////////////////////////
// cleanup

bool
CControlObject::cleanup(void)
{

    spdlog::debug("ControlObject: cleanup - Giving worker threads time to stop "
                  "operations...");

    spdlog::debug("ControlObject: cleanup - Stopping device worker thread...");

    try {
        stopDeviceWorkerThreads();
    }
    catch (...) {
        spdlog::error(
          "REST: Exception occurred when stoping device worker threads");
    }

    spdlog::debug(
      "ControlObject: cleanup - Stopping VSCP Server worker thread...");

    // stopDaemonWorkerThread(); *****

    spdlog::debug("ControlObject: cleanup - Stopping client worker thread...");

    try {
        stopClientMsgWorkerThread();
    }
    catch (...) {
        spdlog::error("Exception occurred when stoping client worker thread");
    }

    spdlog::debug(
      "ControlObject: cleanup - Stopping Web Server worker thread...");

    try {
        // stop_webserver();
    }
    catch (...) {
        spdlog::error("cleanup: Exception occurred when stoping web server");
    }

    spdlog::debug("ControlObject: cleanup - Stopping TCP/IP worker thread...");

    try {
        stopTcpipWorkerThread();
    }
    catch (...) {
        spdlog::error("cleanup: Exception occurred when stoping tcp/ip server");
    }

    m_vscpdb.close();

    spdlog::debug("Controlobject:  Cleanup done.");

    return true;
}

/////////////////////////////////////////////////////////////////////////////
// startClientMsgWorkerThread
//

bool
CControlObject::startClientMsgWorkerThread(void)
{

    spdlog::debug("Controlobject: Starting client worker thread...");

    if (pthread_create(&m_clientMsgWorkerThread,
                       NULL,
                       clientMsgWorkerThread,
                       this)) {

        spdlog::error("Controlobject: Unable to start client thread.");
        return false;
    }

    return true;
}

/////////////////////////////////////////////////////////////////////////////
// stopClientMsgWorkerThread
//

bool
CControlObject::stopClientMsgWorkerThread(void)
{
    // Request therad to terminate
    setclientWorkerThreadQuit();
    pthread_join(m_clientMsgWorkerThread, NULL);

    return true;
}

/////////////////////////////////////////////////////////////////////////////
// startTcpipWorkerThread
//

bool
CControlObject::startTcpipWorkerThread(void)
{
    spdlog::debug("Controlobject: Starting TCP/IP interface...");

    if (pthread_create(&m_tcpipWorkerThread,
                       NULL,
                       tcpipWorkerThread,
                       &m_tcpipSrv)) {
        spdlog::error(
          "Controlobject: Unable to start the tcp/ip worker thread.");
        return false;
    }

    return true;
}

/////////////////////////////////////////////////////////////////////////////
// stopTcpipWorkerThread
//

bool
CControlObject::stopTcpipWorkerThread(void)
{
    // Tell the thread it's time to quit
    m_tcpipSrv.stopServer();

    spdlog::debug("Controlobject: Terminating TCP/IP worker thread.");

    pthread_join(m_tcpipWorkerThread, NULL);

    spdlog::debug("Controlobject: Terminated TCP thread.");

    return true;
}

////////////////////////////////////////////////////////////////////////////////
// startDeviceWorkerThreads
//

bool
CControlObject::startDeviceWorkerThreads(void)
{
    CDeviceItem* pDeviceItem;

    spdlog::debug("[Controlobject][Driver] - Starting drivers...");

    std::deque<CDeviceItem*>::iterator it;
    for (it = m_deviceList.m_devItemList.begin();
         it != m_deviceList.m_devItemList.end();
         ++it) {

        pDeviceItem = *it;
        if (NULL != pDeviceItem) {

            spdlog::debug("Controlobject: [Driver] - Preparing: {}",
                          pDeviceItem->getName().c_str());

            // Just start if enabled
            if (!pDeviceItem->isEnabled())
                continue;

            spdlog::debug("Controlobject: [Driver] - Starting: {}",
                          pDeviceItem->getName().c_str());

            // Start  the driver logic
            pDeviceItem->startDriver(this);

        } // Valid device item
    }

    return true;
}

#ifdef WIN32
///////////////////////////////////////////////////////////////////////////////
// getFirstWindowsAdapter
//
// Find first operational Ethernet/Wi-Fi adapter. Returns its MAC address and
// first usable IPv4 address (ip is left zeroed if there is none).
//

static bool
getFirstWindowsAdapter(uint8_t mac[6], uint8_t ip[4])
{
    ULONG size = 16 * 1024;
    std::vector<uint8_t> buf;
    ULONG rc;

    for (int tries = 0; tries < 3; tries++) {
        buf.resize(size);
        rc = GetAdaptersAddresses(AF_INET,
                                  GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                    GAA_FLAG_SKIP_DNS_SERVER,
                                  nullptr,
                                  (PIP_ADAPTER_ADDRESSES)buf.data(),
                                  &size);
        if (ERROR_BUFFER_OVERFLOW != rc) {
            break;
        }
    }
    if (NO_ERROR != rc) {
        return false;
    }

    for (PIP_ADAPTER_ADDRESSES a = (PIP_ADAPTER_ADDRESSES)buf.data(); a != nullptr; a = a->Next) {
        if ((IF_TYPE_ETHERNET_CSMACD != a->IfType && IF_TYPE_IEEE80211 != a->IfType) ||
            IfOperStatusUp != a->OperStatus || 6 != a->PhysicalAddressLength) {
            continue;
        }
        const uint8_t* m = a->PhysicalAddress;
        if (0 == (m[0] | m[1] | m[2] | m[3] | m[4] | m[5])) {
            continue;
        }
        memcpy(mac, m, 6);
        for (PIP_ADAPTER_UNICAST_ADDRESS u = a->FirstUnicastAddress; u != nullptr; u = u->Next) {
            if (AF_INET != u->Address.lpSockaddr->sa_family) {
                continue;
            }
            const uint8_t* v = (const uint8_t*)&((sockaddr_in*)u->Address.lpSockaddr)->sin_addr;
            if (0 == v[0] || (169 == v[0] && 254 == v[1])) {
                continue;
            }
            memcpy(ip, v, 4);
            break;
        }
        return true;
    }

    return false;
}
#endif // WIN32

///////////////////////////////////////////////////////////////////////////////
// stopDeviceWorkerThreads
//

bool
CControlObject::stopDeviceWorkerThreads(void)
{
    CDeviceItem* pDeviceItem;

    spdlog::debug("[Controlobject][Driver] - Stopping drivers...");

    std::deque<CDeviceItem*>::iterator iter;
    for (iter = m_deviceList.m_devItemList.begin();
         iter != m_deviceList.m_devItemList.end();
         ++iter) {

        pDeviceItem = *iter;
        if (NULL != pDeviceItem) {

            spdlog::debug("Controlobject: [Driver] - Stopping: {}",
                          pDeviceItem->getName().c_str());

            pDeviceItem->stopDriver();
        }
    }

    return true;
}

/////////////////////////////////////////////////////////////////////////////
// generateSessionId
//

bool
CControlObject::generateSessionId(const char* pKey, std::string &psid)
{
    char buf[8193];

    // Check pointers
    if (NULL == pKey) {
        return false;
    }


    if (strlen(pKey) > 256) {
        return false;
    }

    // Generate a random session ID
    time_t t;
    t = time(NULL);
    sprintf(buf,
            "__%s_%X%X%X%X_be_hungry_stay_foolish_%X%X",
            pKey,
            (unsigned int)rand(),
            (unsigned int)rand(),
            (unsigned int)rand(),
            (unsigned int)t,
            (unsigned int)rand(),
            1337);

    vscp_md5(psid.data(), (const unsigned char*)buf, strlen(buf));

    return true;
}

/////////////////////////////////////////////////////////////////////////////
// getVscpCapabilities
//

bool
CControlObject::getVscpCapabilities(uint8_t* pCapability)
{
    // Check pointer
    if (NULL == pCapability)
        return false;

    uint64_t caps = 0;
    memset(pCapability, 0, 8);

    // VSCP Multicast interface
    // if (m_bEnableMulticast) {
    //     caps |= VSCP_SERVER_CAPABILITY_MULTICAST_CHANNEL;
    // }

    // VSCP TCP/IP interface
    caps |= VSCP_SERVER_CAPABILITY_TCPIP;

    // VSCP UDP interface
    // if (m_udpSrvObj.m_bEnable) {
    //     caps |= VSCP_SERVER_CAPABILITY_UDP;
    // }

    // VSCP Multicast announce interface
    // if (m_bEnableMulticastAnnounce) {
    //     caps |= VSCP_SERVER_CAPABILITY_MULTICAST_ANNOUNCE;
    // }

    // VSCP raw Ethernet interface
    if (1) {
        caps |= VSCP_SERVER_CAPABILITY_RAWETH;
    }

    // IPv6 support
    if (0) {
        caps |= VSCP_SERVER_CAPABILITY_IP6;
    }

    // IPv4 support
    if (0) {
        caps |= VSCP_SERVER_CAPABILITY_IP4;
    }

    // SSL support
    if (1) {
        caps |= VSCP_SERVER_CAPABILITY_SSL;
    }

    // +2 tcp/ip connections support
    caps |= VSCP_SERVER_CAPABILITY_TWO_CONNECTIONS;

    // AES256
    caps |= VSCP_SERVER_CAPABILITY_AES256;

    // AES192
    caps |= VSCP_SERVER_CAPABILITY_AES192;

    // AES128
    caps |= VSCP_SERVER_CAPABILITY_AES128;

    for (int i = 0; i < 8; i++) {
        pCapability[i] = caps & 0xff;
        caps           = caps >> 8;
    }

    return true;
}

//////////////////////////////////////////////////////////////////////////////
// addKnowNode
//

void
CControlObject::addKnownNode(cguid& guid, cguid& ifguid, std::string& name)
{
    ; // TODO
}

///////////////////////////////////////////////////////////////////////////////
// discovery
//

void
CControlObject::discovery(const vscpEvent* pev)
{
    if ((nullptr == pev) || !m_vscpdb.isOpen()) {
        return;
    }

    cguid guid(pev->GUID);
    std::string isoTime;
    if (1 == m_vscpdb.discover(guid.getAsString(), isoTime)) {
        spdlog::info("Discovery: new node {} (class {} type {})",
                     guid.getAsString(),
                     pev->vscp_class,
                     pev->vscp_type);
    }
}

///////////////////////////////////////////////////////////////////////////////
//  getGuidFromMacAddress
//

bool
CControlObject::getGuidFromMacAddress(cguid& guid)
{
#ifdef WIN32
    guid.clear();

    uint8_t mac[6] = { 0 };
    uint8_t ip[4]  = { 0 };
    if (!getFirstWindowsAdapter(mac, ip)) {
        spdlog::error("Failed to find a physical Ethernet/Wi-Fi adapter.");
        return false;
    }

    for (int i = 0; i < 7; i++) {
        guid.setAt(i, 0xff);
    }
    guid.setAt(7, 0xfe);
    for (int i = 0; i < 6; i++) {
        guid.setAt(8 + i, mac[i]);
    }
    guid.setAt(14, 0);
    guid.setAt(15, 0);

    return true;

#else
    uint8_t mac[6] = { 0 };
    bool found     = false;

    guid.clear();

    struct ifaddrs* ifap = nullptr;
    if (0 != getifaddrs(&ifap)) {
        spdlog::error("getifaddrs failed. [{}]", strerror(errno));
        return false;
    }

    // Find first physical Ethernet/Wi-Fi interface
    for (struct ifaddrs* ifa = ifap; ifa != nullptr && !found; ifa = ifa->ifa_next) {

        if (nullptr == ifa->ifa_addr || (ifa->ifa_flags & IFF_LOOPBACK)) {
            continue;
        }

        const uint8_t* p = nullptr;

#ifdef __linux__
        if (ifa->ifa_addr->sa_family != AF_PACKET) {
            continue;
        }
        struct sockaddr_ll* sll = (struct sockaddr_ll*)ifa->ifa_addr;
        if (sll->sll_hatype != ARPHRD_ETHER || sll->sll_halen != 6) {
            continue;
        }
        // Physical devices have a "device" link (skips docker, veth, bridges, ...)
        std::string devpath = std::string("/sys/class/net/") + ifa->ifa_name + "/device";
        if (0 != access(devpath.c_str(), F_OK)) {
            continue;
        }
        p = sll->sll_addr;
#else
        if (ifa->ifa_addr->sa_family != AF_LINK) {
            continue;
        }
        struct sockaddr_dl* sdl = (struct sockaddr_dl*)ifa->ifa_addr;
        // enN are the Ethernet/Wi-Fi devices on macOS (skips bridge, awdl, llw, utun, ...)
        if (sdl->sdl_type != IFT_ETHER || sdl->sdl_alen != 6 || 0 != strncmp(ifa->ifa_name, "en", 2)) {
            continue;
        }
        p = (const uint8_t*)LLADDR(sdl);
#endif

        if (0 == (p[0] | p[1] | p[2] | p[3] | p[4] | p[5])) {
            continue;
        }
        memcpy(mac, p, 6);
        found = true;
        spdlog::debug("Using interface {} MAC address: {:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                      ifa->ifa_name,
                      mac[0],
                      mac[1],
                      mac[2],
                      mac[3],
                      mac[4],
                      mac[5]);
    }

    freeifaddrs(ifap);

    if (!found) {
        spdlog::error("Failed to find a physical Ethernet/Wi-Fi interface.");
        return false;
    }

    for (int i = 0; i < 7; i++) {
        guid.setAt(i, 0xff);
    }
    guid.setAt(7, 0xfe);
    for (int i = 0; i < 6; i++) {
        guid.setAt(8 + i, mac[i]);
    }
    guid.setAt(14, 0);
    guid.setAt(15, 0);

    return true;

#endif // WIN32
}

///////////////////////////////////////////////////////////////////////////////
//  getGuidFromIPAddress
//

bool
CControlObject::getGuidFromIPAddress(cguid& guid)
{
    // Clear the GUID
    guid.clear();

    guid.setAt(0, 0xff);
    guid.setAt(1, 0xff);
    guid.setAt(2, 0xff);
    guid.setAt(3, 0xff);
    guid.setAt(4, 0xff);
    guid.setAt(5, 0xff);
    guid.setAt(6, 0xff);
    guid.setAt(7, 0xfd);

    uint8_t ip[4] = { 0 };

#ifndef WIN32
    // Prefer the address of the first physical Ethernet/Wi-Fi interface
    bool found            = false;
    struct ifaddrs* ifap = nullptr;
    if (0 == getifaddrs(&ifap)) {
        for (struct ifaddrs* ifa = ifap; ifa != nullptr && !found; ifa = ifa->ifa_next) {

            if (nullptr == ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET ||
                (ifa->ifa_flags & IFF_LOOPBACK) || !(ifa->ifa_flags & IFF_UP)) {
                continue;
            }
#ifdef __linux__
            // Physical devices have a "device" link (skips docker, veth, bridges, ...)
            std::string devpath = std::string("/sys/class/net/") + ifa->ifa_name + "/device";
            if (0 != access(devpath.c_str(), F_OK)) {
                continue;
            }
#else
            if (0 != strncmp(ifa->ifa_name, "en", 2)) {
                continue;
            }
#endif
            const uint8_t* a = (const uint8_t*)&((struct sockaddr_in*)ifa->ifa_addr)->sin_addr;
            if (0 == a[0] || (169 == a[0] && 254 == a[1])) {
                continue; // Unspecified or link-local
            }
            memcpy(ip, a, 4);
            found = true;
        }
        freeifaddrs(ifap);
    }

#else
    bool found = false;
    {
        uint8_t m[6];
        found = getFirstWindowsAdapter(m, ip) && (ip[0] != 0);
    }
#endif

    if (!found)
    {
        // Fallback: first address of the host name
        char szName[128] = { 0 };
        gethostname(szName, sizeof(szName) - 1);
        struct hostent* lpLocalHostEntry = gethostbyname(szName);
        if (NULL == lpLocalHostEntry || NULL == lpLocalHostEntry->h_addr_list[0] ||
            lpLocalHostEntry->h_length < 4) {
            return false;
        }
        memcpy(ip, lpLocalHostEntry->h_addr_list[0], 4);
    }

    guid.setAt(8, ip[0]);
    guid.setAt(9, ip[1]);
    guid.setAt(10, ip[2]);
    guid.setAt(11, ip[3]);

    guid.setAt(12, 0);
    guid.setAt(13, 0);
    guid.setAt(14, 0);
    guid.setAt(15, 0);

    return true;
}

///////////////////////////////////////////////////////////////////////////////
// getSystemKey
//

uint8_t*
CControlObject::getSystemKey(uint8_t* pKey)
{
    if (NULL != pKey) {
        memcpy(pKey, m_systemKey.data(), 32);
    }

    return reinterpret_cast<uint8_t*>(m_systemKey.data());
}

///////////////////////////////////////////////////////////////////////////////
// getHmacKey
//

uint8_t*
CControlObject::getHmacKey(uint8_t* pKey)
{
    if (NULL != pKey) {
        memcpy(pKey, m_hmacKey.data(), 32);
    }

    return reinterpret_cast<uint8_t*>(m_hmacKey.data());
}

///////////////////////////////////////////////////////////////////////////////
// getSystemKeyMD5
//

void
CControlObject::getSystemKeyMD5(std::string& strKey)
{
    char digest[33];
    vscp_md5(digest,
             reinterpret_cast<const unsigned char*>(m_systemKey.data()),
             m_systemKey.size());
    strKey = digest;
}

///////////////////////////////////////////////////////////////////////////////
// sendEvent
//
// !!! pEventToSend must be deallocated by sender !!!
//

bool
CControlObject::sendEvent(CClientItem* pClientItem, vscpEvent* peventToSend)
{
    bool bSent = false;

    // Check pointers
    if (NULL == pClientItem) {
        syslog(LOG_ERR, "sendEvent - null clientItem");
        return false;
    }
    if (NULL == peventToSend) {
        syslog(LOG_ERR, "sendEvent - null event");
        return false;
    }

    // If timestamp is nulled make one
    if (0 == peventToSend->timestamp) {
        peventToSend->timestamp = vscp_makeTimeStamp();
    }

    // If obid is nulled set client interface id
    if (0 == peventToSend->obid) {
        peventToSend->obid = pClientItem->getClientID();
    }

    // If GUID is all nilled set interface GUID
    if (vscp_isGUIDEmpty(peventToSend->GUID)) {
        memcpy(peventToSend->GUID,
               pClientItem->getInterfaceGUID().getGUID(),
               16);
    }

    vscpEvent* pEvent = new vscpEvent; // Create new VSCP Event
    if (NULL == pEvent) {
        syslog(LOG_ERR, "sendEvent - Allocation of event failed");
        return false;
    }

    pEvent->pdata = NULL;

    // Copy event
    if (!vscp_copyEvent(pEvent, peventToSend)) {
        vscp_deleteEvent_v2(&pEvent);
        syslog(LOG_ERR, "sendEvent - Event copy failed");
        return false;
    }

    // Save the originating clients id so
    // this client don't get the message back
    if (0 == pEvent->obid) {
        pEvent->obid = pClientItem->getClientID();
    }

    // Level II events between 512-1023 is recognised by the daemon and
    // sent to the correct interface as Level I events if the interface
    // is addressed by the client.
    if ((pEvent->vscp_class <= 1023) && (pEvent->vscp_class >= 512) &&
        (pEvent->sizeData >= 16)) {

        // This event should be sent to the correct interface if it is
        // available on this machine. If not it should be sent to
        // the rest of the network as normal

        cguid destguid;
        destguid.getFromArray(pEvent->pdata);

        destguid.setAt(14, 0); // Interface GUID's have LSB bytes nilled
        destguid.setAt(15, 0);

        spdlog::debug("Level I event over Level II "
                      "dest = {} device = {}",
                      destguid.toString(),
                      pClientItem->getDeviceName());

        if (m_clientList.sendEventToClient(destguid, pEvent)) {
            bSent = true;
        }
        else {
            spdlog::debug("Level I event over Level II: dest = {} not local, "
                          "broadcasting",
                          destguid.toString());
        }

        // Find client
        // pthread_mutex_lock(&m_clientList.m_mutexItemList);

        // std::deque<CClientItem*>::iterator it;
        // for (it = m_clientList.getClientList().begin();
        //      it != m_clientList.getClientList().end();
        //      ++it) {

        //     CClientItem* pItem = *it;

        //     spdlog::debug("Test if = "
        //                   "%s:%s",
        //                   pItem->getInterfaceGUID().toString().c_str(),
        //                   pItem->getDeviceName().c_str());

        //     if (pItem->getInterfaceGUID() == destguid) {
        //         // Found
        //         // pDestClientItem = pItem;
        //         bSent = true;
        //         if (!pItem->sendEventToClient(pItem, pEvent)) {
        //             ;
        //         }
        //         break;
        //     }
        // }

        // pthread_mutex_unlock(&m_clientList.m_mutexItemList);
    }

    if (bSent) {
        vscp_deleteEvent_v2(&pEvent);
    }
    else {

        // Post to the main receive queue so the event is distributed to all
        // other clients (the originating client is excluded through obid).
        uint16_t sizeData = pEvent->sizeData;
        if (!m_clientList.enqueueReceiveEvent(pEvent)) {
            vscp_deleteEvent_v2(&pEvent);
            pClientItem->getStatistics().cntOverruns++;
            spdlog::error("sendEvent - main receive queue full");
            return false;
        }
        pClientItem->getStatistics().cntReceiveFrames++;
        pClientItem->getStatistics().cntReceiveData += sizeData;
        // pthread_mutex_lock(&m_mutex_ClientOutputQueue);
        // m_clientOutputQueue.push_back(pEvent);

        // // TX Statistics
        // pClientItem->getStatistics().cntTransmitData += pEvent->sizeData;
        // pClientItem->getStatistics().cntTransmitFrames++;

        // pthread_mutex_unlock(&m_mutex_ClientOutputQueue);

        //sem_post(&m_semClientOutputQueue);

        // else {
        //     if (__VSCP_DEBUG_EXTRA) {
        //         syslog(LOG_DEBUG, "sendEvent - overrun");
        //     }
        //     pClientItem->m_statistics.cntOverruns++;
        //     vscp_deleteEvent_v2(&pEvent);
        //     return false;
        // }
    }

    return true;
}

///////////////////////////////////////////////////////////////////////////////
// sendEvent
//

bool
CControlObject::sendEvent(CClientItem* pClientItem, vscpEventEx* pex)
{
    bool rv;
    vscpEvent ev;

    if (!vscp_convertEventExToEvent(&ev, pex)) {
        syslog(LOG_ERR, "sendEvent: Failed in vscp_convertEventExToEvent");
        return false;
    }

    if (!(rv = sendEvent(pClientItem, &ev))) {
        syslog(LOG_ERR, "sendEvent: Failed to send event");
    }

    vscp_deleteEvent(&ev);

    return rv;
}

// ----------------------------------------------------------------------------

namespace {

const size_t MAX_KEY_FILE_SIZE     = 4096;
const size_t MAX_TLS_KEY_FILE_SIZE = 1024 * 1024;

/*
    Read a file holding secret material straight into locked memory. The
    stream is unbuffered so no copy of the content is left in a stream buffer.
*/
bool
readSecretFile(const std::string& path, secure_string& out, size_t maxSize)
{
    secure_wipe(out);

    std::ifstream in;
    in.rdbuf()->pubsetbuf(nullptr, 0);
    in.open(path, std::ios::in | std::ios::binary);
    if (!in) {
        return false;
    }

    in.seekg(0, std::ios::end);
    std::streamoff size = in.tellg();
    if ((size < 0) || (static_cast<unsigned long long>(size) > maxSize)) {
        return false;
    }
    in.seekg(0, std::ios::beg);

    out.reserve(std::max(static_cast<size_t>(size), SECURE_STRING_MIN_CAPACITY));
    out.resize(static_cast<size_t>(size));
    if ((size > 0) && !in.read(&out[0], size)) {
        secure_wipe(out);
        return false;
    }

    return true;
}

} // namespace

///////////////////////////////////////////////////////////////////////////////
// readConfiguration
//
// Read the configuration JSON file
//

bool
CControlObject::readConfiguration(const std::string& strcfgfile)
{

    spdlog::debug("Reading full JSON configuration from {}",
                  strcfgfile.c_str());

    json j;
    try {
        std::ifstream in(strcfgfile, std::ifstream::in);
        if (!in.is_open()) {
            spdlog::error("Failed to open configuration file {}",
                          strcfgfile.c_str());
            return false;
        }
        in >> j;
    }
    catch (const std::exception& ex) {
        spdlog::error("Failed to parse JSON configuration file {}: {}",
                      strcfgfile.c_str(),
                      ex.what());
        return false;
    }
    catch (...) {
        spdlog::error("Failed to parse JSON configuration file {}",
                      strcfgfile.c_str());
        return false;
    }

    auto get_string = [](const json& node, const char* key, std::string& out) {
        if (node.contains(key) && node[key].is_string()) {
            out = node[key].get<std::string>();
            spdlog::debug("ReadConfig: Read string setting '{}'.", key);
            return true;
        }
        spdlog::debug("ReadConfig: String setting '{}' missing or invalid; "
                      "default retained.",
                      key);
        return false;
    };

    auto get_bool = [](const json& node, const char* key, bool& out) {
        if (!node.contains(key)) {
            return false;
        }
        if (node[key].is_boolean()) {
            out = node[key].get<bool>();
            return true;
        }
        if (node[key].is_string()) {
            std::string v = node[key].get<std::string>();
            vscp_makeLower(v);
            out = ("true" == v) || ("1" == v) || ("yes" == v);
            return true;
        }
        if (node[key].is_number_integer()) {
            out = (0 != node[key].get<int>());
            return true;
        }
        return false;
    };

    auto get_uint = [](const json& node, const char* key, uint32_t& out) {
        if (node.contains(key) && node[key].is_number_integer()) {
            out = node[key].get<uint32_t>();
            spdlog::debug("ReadConfig: Read integer setting '{}'.", key);
            return true;
        }
        spdlog::debug("ReadConfig: Integer setting '{}' missing or invalid; "
                      "default retained.",
                      key);
        return false;
    };

    // Logging
    if (!(j.contains("logging") && j["logging"].is_object())) {
        spdlog::debug(
          "ReadConfig: logging object. Defaults will be used for all values.");
    }
    else {

        // Logging: file-enable-log
        if (j["logging"].contains("file-enable-log")) {
            try {
                m_bEnableFileLog = j["logging"]["file-enable-log"].get<bool>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'file-enable-log' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'file-enable-log' "
                              "due to unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'file-enable-log' set to {}",
                          m_bEnableFileLog ? "true" : "false");
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING "
                          "'file-enable-log' Defaults will be used.");
        }

        // Logging: file-log-level
        if (j["logging"].contains("file-log-level")) {
            std::string str;
            try {
                str = j["logging"]["file-log-level"].get<std::string>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'file-log-level' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'file-log-level' due "
                              "to unknown error.");
            }
            vscp_makeLower(str);
            if (std::string::npos != str.find("off")) {
                m_fileLogLevel = spdlog::level::off;
                spdlog::debug(
                  "ReadConfig: LOGGING 'file-log-level' set to 'off'.");
            }
            else if (std::string::npos != str.find("critical")) {
                m_fileLogLevel = spdlog::level::critical;
                spdlog::debug(
                  "ReadConfig: LOGGING 'file-log-level' set to 'critical'.");
            }
            else if (std::string::npos != str.find("err")) {
                m_fileLogLevel = spdlog::level::err;
                spdlog::debug(
                  "ReadConfig: LOGGING 'file-log-level' set to 'err'.");
            }
            else if (std::string::npos != str.find("warn")) {
                m_fileLogLevel = spdlog::level::warn;
                spdlog::debug(
                  "ReadConfig: LOGGING 'file-log-level' set to 'warn'.");
            }
            else if (std::string::npos != str.find("info")) {
                m_fileLogLevel = spdlog::level::info;
                spdlog::debug(
                  "ReadConfig: LOGGING 'file-log-level' set to 'info'.");
            }
            else if (std::string::npos != str.find("debug")) {
                m_fileLogLevel = spdlog::level::debug;
                spdlog::debug(
                  "ReadConfig: LOGGING 'file-log-level' set to 'debug'.");
            }
            else if (std::string::npos != str.find("trace")) {
                m_fileLogLevel = spdlog::level::trace;
                spdlog::debug(
                  "ReadConfig: LOGGING 'file-log-level' set to 'trace'.");
            }
            else {
                spdlog::debug("ReadConfig: LOGGING 'file-log-level' has "
                              "invalid value [{}]. Default value used.",
                              str);
            }
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING 'file-log-level' "
                          "Defaults will be used.");
        }

        // Logging: file-pattern
        if (j["logging"].contains("file-pattern")) {
            try {
                m_fileLogPattern =
                  j["logging"]["file-pattern"].get<std::string>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'file-pattern' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'file-pattern' due "
                              "to unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'file-pattern' set to {}.",
                          m_fileLogPattern);
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING 'file-pattern' "
                          "Defaults will be used.");
        }

        // Logging: file-path
        if (j["logging"].contains("file-path")) {
            try {
                m_path_to_log_file =
                  j["logging"]["file-path"].get<std::string>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'file-path' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'file-path' due to "
                              "unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'file-path' set to '{}'.",
                          m_path_to_log_file);
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING 'file-path' "
                          "Defaults will be used.");
        }

        // Logging: file-max-size
        if (j["logging"].contains("file-max-size")) {
            try {
                m_max_log_size = j["logging"]["file-max-size"].get<uint32_t>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'file-max-size' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'file-max-size' due "
                              "to unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'file-max-size' set to '{}'.",
                          m_max_log_size);
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING 'file-max-size' "
                          "Defaults will be used.");
        }

        // Logging: file-max-files
        if (j["logging"].contains("file-max-files")) {
            try {
                m_max_log_files =
                  j["logging"]["file-max-files"].get<uint16_t>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'file-max-files' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'file-max-files' due "
                              "to unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'file-max-files' set to '{}'.",
                          m_max_log_files);
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING 'file-max-files' "
                          "Defaults will be used.");
        }

        // Console

        // Logging: console-enable-log
        if (j["logging"].contains("console-enable-log")) {
            try {
                m_bEnableConsoleLog =
                  j["logging"]["console-enable-log"].get<bool>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'console-enable-log' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'console-enable-log' "
                              "due to unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'console-enable-log' set to {}",
                          m_bEnableConsoleLog ? "true" : "false");
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING "
                          "'console-enable-log' Defaults will be used.");
        }

        // Logging: console-log-level
        if (j["logging"].contains("console-log-level")) {
            std::string str;
            try {
                str = j["logging"]["console-log-level"].get<std::string>();
            }
            catch (const std::exception& ex) {
                spdlog::error("ReadConfig: Failed to read "
                              "'console-enable-level' Error='{}'",
                              ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read "
                              "'console-enable-level' due to unknown error.");
            }
            vscp_makeLower(str);
            if (std::string::npos != str.find("off")) {
                m_consoleLogLevel = spdlog::level::off;
                spdlog::debug(
                  "ReadConfig: LOGGING 'console-log-level' set to 'off'.");
            }
            else if (std::string::npos != str.find("critical")) {
                m_consoleLogLevel = spdlog::level::critical;
                spdlog::debug(
                  "ReadConfig: LOGGING 'console-log-level' set to 'critical'.");
            }
            else if (std::string::npos != str.find("err")) {
                m_consoleLogLevel = spdlog::level::err;
                spdlog::debug(
                  "ReadConfig: LOGGING 'console-log-level' set to 'err'.");
            }
            else if (std::string::npos != str.find("warn")) {
                m_consoleLogLevel = spdlog::level::warn;
                spdlog::debug(
                  "ReadConfig: LOGGING 'console-log-level' set to 'warn'.");
            }
            else if (std::string::npos != str.find("info")) {
                m_consoleLogLevel = spdlog::level::info;
                spdlog::debug(
                  "ReadConfig: LOGGING 'console-log-level' set to 'info'.");
            }
            else if (std::string::npos != str.find("debug")) {
                m_consoleLogLevel = spdlog::level::debug;
                spdlog::debug(
                  "ReadConfig: LOGGING 'console-log-level' set to 'debug'.");
            }
            else if (std::string::npos != str.find("trace")) {
                m_consoleLogLevel = spdlog::level::trace;
                spdlog::debug(
                  "ReadConfig: LOGGING 'console-log-level' set to 'trace'.");
            }
            else {
                spdlog::debug("ReadConfig: LOGGING 'console-log-level' has "
                              "invalid value [{}]. Default value used.",
                              str);
            }
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING 'file-log-level' "
                          "Defaults will be used.");
        }

        // Logging: console-pattern
        if (j["logging"].contains("console-pattern")) {
            try {
                m_consoleLogPattern =
                  j["logging"]["console-pattern"].get<std::string>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'console-pattern' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'console-pattern' "
                              "due to unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'console-pattern' set to {}.",
                          m_consoleLogPattern);
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING "
                          "'console-pattern' Defaults will be used.");
        }

        // syslog

        // Logging: syslog-enable-log
        if (j["logging"].contains("syslog-enable-log")) {
            try {
                m_bEnableSysLog = j["logging"]["syslog-enable-log"].get<bool>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'syslog-enable-log' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'syslog-enable-log' "
                              "due to unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'syslog-enable-log' set to {}",
                          m_bEnableSysLog ? "true" : "false");
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING "
                          "'syslog-enable-log' Defaults will be used.");
        }

        // Logging: syslog-log-level
        if (j["logging"].contains("syslog-log-level")) {
            std::string str;
            try {
                str = j["logging"]["syslog-log-level"].get<std::string>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'syslog-log-level' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'syslog-log-level' "
                              "due to unknown error.");
            }
            vscp_makeLower(str);
            if (std::string::npos != str.find("off")) {
                m_sysLogLevel = spdlog::level::off;
                spdlog::debug(
                  "ReadConfig: LOGGING 'syslog-log-level' set to 'off'.");
            }
            else if (std::string::npos != str.find("critical")) {
                m_sysLogLevel = spdlog::level::critical;
                spdlog::debug(
                  "ReadConfig: LOGGING 'syslog-log-level' set to 'critical'.");
            }
            else if (std::string::npos != str.find("err")) {
                m_sysLogLevel = spdlog::level::err;
                spdlog::debug(
                  "ReadConfig: LOGGING 'syslog-log-level' set to 'err'.");
            }
            else if (std::string::npos != str.find("warn")) {
                m_sysLogLevel = spdlog::level::warn;
                spdlog::debug(
                  "ReadConfig: LOGGING 'syslog-log-level' set to 'warn'.");
            }
            else if (std::string::npos != str.find("info")) {
                m_sysLogLevel = spdlog::level::info;
                spdlog::debug(
                  "ReadConfig: LOGGING 'syslog-log-level' set to 'info'.");
            }
            else if (std::string::npos != str.find("debug")) {
                m_sysLogLevel = spdlog::level::debug;
                spdlog::debug(
                  "ReadConfig: LOGGING 'syslog-log-level' set to 'debug'.");
            }
            else if (std::string::npos != str.find("trace")) {
                m_sysLogLevel = spdlog::level::trace;
                spdlog::debug(
                  "ReadConfig: LOGGING 'syslog-log-level' set to 'trace'.");
            }
            else {
                spdlog::debug("ReadConfig: LOGGING 'syslog-log-level' has "
                              "invalid value [{}]. Default value used.",
                              str);
            }
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING "
                          "'syslog-log-level' Defaults will be used.");
        }

        // Logging: syslog-ident
        if (j["logging"].contains("syslog-ident")) {
            try {
                m_sysLogIdent = j["logging"]["syslog-ident"].get<std::string>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'syslog-ident' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'syslog-ident' due "
                              "to unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'syslog-ident' set to {}.",
                          m_sysLogIdent);
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING 'syslog-ident' "
                          "Defaults will be used.");
        }

        // UDP logging
        if (j["logging"].contains("udp-enable-log")) {
            try {
                m_bEnableUdpLog = j["logging"]["udp-enable-log"].get<bool>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'udp-enable-log' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'udp-enable-log' due "
                              "to unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'udp-enable-log' set to {}",
                          m_bEnableUdpLog ? "true" : "false");
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING 'udp-enable-log' "
                          "Defaults will be used.");
        }

        // UDP logging level
        if (j["logging"].contains("udp-log-level")) {
            std::string str;
            try {
                str = j["logging"]["udp-log-level"].get<std::string>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'udp-log-level' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'udp-log-level' due "
                              "to unknown error.");
            }
            vscp_makeLower(str);
            if (std::string::npos != str.find("off")) {
                m_udpLogLevel = spdlog::level::off;
                spdlog::debug(
                  "ReadConfig: LOGGING 'udp-log-level' set to 'off'.");
            }
            else if (std::string::npos != str.find("critical")) {
                m_udpLogLevel = spdlog::level::critical;
                spdlog::debug(
                  "ReadConfig: LOGGING 'udp-log-level' set to 'critical'.");
            }
            else if (std::string::npos != str.find("err")) {
                m_udpLogLevel = spdlog::level::err;
                spdlog::debug(
                  "ReadConfig: LOGGING 'udp-log-level' set to 'err'.");
            }
            else if (std::string::npos != str.find("warn")) {
                m_udpLogLevel = spdlog::level::warn;
                spdlog::debug(
                  "ReadConfig: LOGGING 'udp-log-level' set to 'warn'.");
            }
            else if (std::string::npos != str.find("info")) {
                m_udpLogLevel = spdlog::level::info;
                spdlog::debug(
                  "ReadConfig: LOGGING 'udp-log-level' set to 'info'.");
            }
            else if (std::string::npos != str.find("debug")) {
                m_udpLogLevel = spdlog::level::debug;
                spdlog::debug(
                  "ReadConfig: LOGGING 'udp-log-level' set to 'debug'.");
            }
            else if (std::string::npos != str.find("trace")) {
                m_udpLogLevel = spdlog::level::trace;
                spdlog::debug(
                  "ReadConfig: LOGGING 'udp-log-level' set to 'trace'.");
            }
            else {
                spdlog::debug("ReadConfig: LOGGING 'udp-log-level' has invalid "
                              "value [{}]. Default value used.",
                              str);
            }
        } // UDP logging level

        // Logging: udp-pattern
        if (j["logging"].contains("udp-pattern")) {
            try {
                m_udpLogPattern =
                  j["logging"]["udp-pattern"].get<std::string>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'udp-pattern' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'udp-pattern' due to "
                              "unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'udp-pattern' set to {}.",
                          m_udpLogPattern);
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING 'udp-pattern'. "
                          "Defaults will be used.");
        }

        // Logging: udp-host
        if (j["logging"].contains("udp-host")) {
            try {
                m_udpLogHost = j["logging"]["udp-host"].get<std::string>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'udp-host' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error("ReadConfig: Failed to read 'udp-host' due to "
                              "unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'udp-host' set to {}.",
                          m_udpLogHost);
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING 'udp-host' "
                          "Defaults will be used.");
        }

        // Logging: udp-port
        if (j["logging"].contains("udp-port")) {
            try {
                m_udpLogPort = j["logging"]["udp-port"].get<uint16_t>();
            }
            catch (const std::exception& ex) {
                spdlog::error(
                  "ReadConfig: Failed to read 'udp-port' Error='{}'",
                  ex.what());
            }
            catch (...) {
                spdlog::error(
                  "Failed to read 'udp-port' due to unknown error.");
            }
            spdlog::debug("ReadConfig: LOGGING 'udp-port' set to {}.",
                          m_udpLogPort);
        }
        else {
            spdlog::debug("ReadConfig: Failed to read LOGGING 'udp-port' "
                          "Defaults will be used.");
        }

    } // logging

    // Top-level/general fields.
    get_string(j, "runasuser", m_runAsUser);
    get_string(j, "servername", m_strServerName);

    // Databases shared with the VSCP MQTT daemon. An empty "maindb" turns
    // discovery off. "discoverydb" is accepted for compatibility; discovery
    // is kept in maindb, as in the MQTT daemon.
    get_string(j, "classtypedb", m_pathClassTypeDefinitionDb);
    get_string(j, "maindb", m_pathMainDb);
    spdlog::debug("ReadConfig: 'classtypedb' = {} 'maindb' = {}",
                  m_pathClassTypeDefinitionDb,
                  m_pathMainDb);

    // GUID is set from mac address or IP address if not explicitly specified.
    // This is done in the constructor
    if (j.contains("guid") && j["guid"].is_string()) {
        m_guid.getFromString(j["guid"].get<std::string>());
        spdlog::debug("ReadConfig: Read top-level GUID={}.", m_guid.toString());
    }
    else {  
        spdlog::debug(
          "ReadConfig: 'guid' not found or invalid, using default GUID.");
    }

    // Optional legacy/general object support.
    if (j.contains("general") && j["general"].is_object()) {
        const json& g = j["general"];
        get_string(g, "runasuser", m_runAsUser);
        get_string(g, "servername", m_strServerName);
        get_string(g, "classtypedb", m_pathClassTypeDefinitionDb);
        get_string(g, "maindb", m_pathMainDb);
        if (g.contains("guid") && g["guid"].is_string()) {
            m_guid.getFromString(g["guid"].get<std::string>());
            spdlog::debug("ReadConfig: Read general 'guid' GUID={}.", m_guid.toString() );
        }
        if (g.contains("clientbuffersize") &&
            g["clientbuffersize"].is_number_integer()) {
            m_maxItemsInClientReceiveQueue =
              g["clientbuffersize"].get<uint32_t>();
            spdlog::debug("ReadConfig: Read general 'clientbuffersize' as {}.",
                          m_maxItemsInClientReceiveQueue);
        }
        else {
            spdlog::debug("ReadConfig: General 'clientbuffersize' missing or "
                          "invalid; default retained.");
        }
    }
    else {
        spdlog::debug("ReadConfig: 'general' object missing or invalid; "
                      "defaults retained.");
    }

    // Security.
    m_hasHmacKey = false;
    if (j.contains("security") && j["security"].is_object()) {
        const json& sec = j["security"];
        //get_string(sec, "admin", m_admin_user);
        //get_string(sec, "password", m_admin_password);
        //get_string(sec, "allowfrom", m_admin_allowfrom);
        if (sec.contains("vscptoken") && sec["vscptoken"].is_string()) {
            // Move the token into locked memory and wipe the parsed copy.
            std::string& token =
              j["security"]["vscptoken"].get_ref<std::string&>();
            m_vscptoken.assign(token.begin(), token.end());
            secure_wipe(token);
            spdlog::debug("ReadConfig: Read security 'vscptoken'.");
        }

        // Read a hex encoded key from the file given by the config entry.
        // The target is only updated if the file holds a key of a valid size.
        auto read_key_file = [&sec](const char* name,
                                    secure_string& target,
                                    std::initializer_list<size_t> validSizes) {
            if (!sec.contains(name) || !sec[name].is_string() ||
                sec[name].get<std::string>().empty()) {
                spdlog::debug("ReadConfig: Security '{}' key file missing or "
                              "invalid; default retained.",
                              name);
                return false;
            }

            std::string path = sec[name].get<std::string>();
            secure_string raw;
            if (!readSecretFile(path, raw, MAX_KEY_FILE_SIZE)) {
                spdlog::error("ReadConfig: Unable to read security '{}' key "
                              "file '{}'; default retained.",
                              name,
                              path);
                return false;
            }

            secure_string hex;
            hex.reserve(std::max(raw.size(), SECURE_STRING_MIN_CAPACITY));
            for (char c : raw) {
                if (isspace(static_cast<unsigned char>(c))) {
                    continue;
                }
                if (!isxdigit(static_cast<unsigned char>(c))) {
                    spdlog::error("ReadConfig: Security '{}' key file '{}' "
                                  "contains non hex characters; default "
                                  "retained.",
                                  name,
                                  path);
                    return false;
                }
                hex += c;
            }

            uint8_t buf[32] = { 0 };
            size_t n = vscp_hexStr2ByteArray(buf, sizeof(buf), hex.c_str());
            if ((hex.length() != 2 * n) ||
                (std::find(validSizes.begin(), validSizes.end(), n) ==
                 validSizes.end())) {
                spdlog::error("ReadConfig: Security '{}' key file '{}' does "
                              "not hold a valid hex key; default retained.",
                              name,
                              path);
                sodium_memzero(buf, sizeof(buf));
                return false;
            }

            target.assign(reinterpret_cast<const char*>(buf), sizeof(buf));
            sodium_memzero(buf, sizeof(buf));
            spdlog::debug("ReadConfig: Read security '{}' key ({} bits) from "
                          "'{}'.",
                          name,
                          n * 8,
                          path);
            return true;
        };

        read_key_file("key", m_systemKey, { 16, 24, 32 });
        m_hasHmacKey = read_key_file("hmac", m_hmacKey, { 32 });
    }
    else {
        spdlog::debug("ReadConfig: 'security' object missing or invalid; "
                      "defaults retained.");
    }

    // TCP/IP section.
    if (j.contains("tcpip") && j["tcpip"].is_object()) {
        const json& jj = j["tcpip"];
        bool b         = false;
        uint32_t n     = 0;

        if (jj.contains("interface-address")) {
            const json& addresses = jj["interface-address"];
            std::vector<std::string> parsedAddresses;
            bool validAddresses = true;

            if (addresses.is_string()) {
                parsedAddresses.push_back(addresses.get<std::string>());
            }
            else if (addresses.is_array()) {
                for (const auto& address : addresses) {
                    if (!address.is_string()) {
                        validAddresses = false;
                        break;
                    }
                    parsedAddresses.push_back(address.get<std::string>());
                }
            }
            else {
                validAddresses = false;
            }

            if (parsedAddresses.empty()) {
                validAddresses = false;
            }
            for (const auto& address : parsedAddresses) {
                if (address.empty()) {
                    validAddresses = false;
                    break;
                }
            }

            if (validAddresses) {
                m_tcpipSrv.setInterfaceAddress(parsedAddresses);
                spdlog::debug(
                  "ReadConfig: Read {} TCP/IP interface address(es).",
                  parsedAddresses.size());
            }
            else {
                spdlog::error(
                  "ReadConfig: TCP/IP 'interface-address' must be a non-empty "
                  "string or a non-empty array of non-empty strings; defaults "
                  "retained.");
            }
        }
        else {
            spdlog::debug("ReadConfig: TCP/IP 'interface-address' missing; "
                          "defaults retained.");
        }

        if (jj.contains("ssl-options") && jj["ssl-options"].is_object()) {
            const json& jjj = jj["ssl-options"];
            std::string ca;
            std::string cert;
            std::string key;
            std::string name;
            get_string(jjj, "cafile", ca);
            get_string(jjj, "certfile", cert);
            get_string(jjj, "keyfile", key);
            get_string(jjj, "name", name);
            auto read_tls_file = [](const std::string& path) {
                if (path.empty()) {
                    return std::string();
                }
                std::ifstream file(path, std::ios::binary);
                if (!file) {
                    spdlog::error("ReadConfig: Unable to read TLS file '{}'.", path);
                    return std::string();
                }
                return std::string((std::istreambuf_iterator<char>(file)),
                                   std::istreambuf_iterator<char>());
            };
            secure_string tlsKey;
            if (!key.empty() &&
                !readSecretFile(key, tlsKey, MAX_TLS_KEY_FILE_SIZE)) {
                spdlog::error("ReadConfig: Unable to read TLS key file '{}'.",
                              key);
            }
            m_tcpipSrv.setTlsOptions(read_tls_file(ca),
                                     read_tls_file(cert),
                                     tlsKey,
                                     name);
        }
        else {
            spdlog::debug("ReadConfig: TCP/IP 'ssl-options' object missing or "
                          "invalid; defaults retained.");
        }
    }
    else {
        spdlog::debug(
          "ReadConfig: 'tcpip' object missing or invalid; defaults retained.");
    }

    // Users.
    if (j.contains("remoteuser") && j["remoteuser"].is_array()) {
        spdlog::debug("ReadConfig: Read 'remoteuser' array with {} entries.",
                      j["remoteuser"].size());

        for (const auto& u : j["remoteuser"]) {
            if (!u.is_object()) {
                spdlog::debug(
                  "ReadConfig: Skipping non-object entry in 'remoteuser'.");
                continue;
            }

            std::string username;
            std::string password;
            std::string fullname;
            std::string note;
            std::string privilege;
            std::string allowfrom;
            std::string allowevents;
            std::string filter;
            std::string mask;
            uint32_t flags = 0;

            get_string(u, "username", username);
            get_string(u, "password", password);
            get_string(u, "fullname", fullname);
            get_string(u, "note", note);
            get_string(u, "privilege", privilege);
            get_string(u, "allowed_remotes", allowfrom);
            get_string(u, "allowed_events", allowevents);
            get_string(u, "filter", filter);
            get_string(u, "mask", mask);
            get_uint(u, "flags", flags);

            // Skip users without a name or password.
            if (username.empty() || password.empty()) {
                continue;
            }

            vscpEventFilter vfilter;
            vscp_clearVSCPFilter(&vfilter);
            bool hasFilter = false;

            if (!filter.empty() && !mask.empty()) {
                hasFilter = vscp_readFilterFromString(&vfilter, filter) &&
                            vscp_readMaskFromString(&vfilter, mask);
            }

            m_userList.addUser(username,
                               password,
                               fullname,
                               note,
                               hasFilter ? &vfilter : NULL,
                               privilege,
                               allowfrom,
                               allowevents,
                               flags);
        }
    }
    else {
        spdlog::debug("ReadConfig: 'remoteuser' array missing or invalid; no "
                      "users loaded.");
    }

    // Drivers.
    if (j.contains("drivers") && j["drivers"].is_object()) {
        const json& drivers = j["drivers"];

        if (drivers.contains("level1") && drivers["level1"].is_array()) {
            for (const auto& drv : drivers["level1"]) {
                if (!drv.is_object()) {
                    continue;
                }
                const bool enabled = drv.value("enable", false);
                spdlog::debug("ReadConfig: Read level I driver 'enable' as {}.",
                              enabled ? "true" : "false");
                if (!enabled || !drv.contains("name") ||
                    !drv.contains("config") || !drv.contains("path") ||
                    !drv.contains("flags") || !drv.contains("guid") ||
                    !drv.contains("translation")) {
                    continue;
                }

                std::string strName = drv["name"].get<std::string>();
                std::replace(strName.begin(), strName.end(), ' ', '_');

                cguid guid;
                guid.getFromString(drv["guid"].get<std::string>());
                spdlog::debug("ReadConfig: Read level I driver '{}' settings: "
                              "name, config, path, flags, guid, translation.",
                              strName);

                if (!m_deviceList.addItem(strName,
                                          drv["config"].get<std::string>(),
                                          drv["path"].get<std::string>(),
                                          drv["flags"].get<uint32_t>(),
                                          guid,
                                          VSCP_DRIVER_LEVEL1,
                                          true,
                                          drv["translation"].get<uint32_t>())) {
                    spdlog::error(
                      "Level I driver not added name={}. Path does not "
                      "exist. - [{}]",
                      strName,
                      drv["path"].get<std::string>());
                }
            }
        }
        else {
            spdlog::debug(
              "ReadConfig: 'drivers.level1' array missing or invalid.");
        }

        if (drivers.contains("level2") && drivers["level2"].is_array()) {
            for (const auto& drv : drivers["level2"]) {
                if (!drv.is_object()) {
                    continue;
                }
                const bool enabled = drv.value("enable", false);
                spdlog::debug(
                  "ReadConfig: Read level II driver 'enable' as {}.",
                  enabled ? "true" : "false");
                if (!enabled || !drv.contains("name") ||
                    !drv.contains("path-config") ||
                    !drv.contains("path-driver") || !drv.contains("guid")) {
                    continue;
                }

                std::string strName = drv["name"].get<std::string>();
                std::replace(strName.begin(), strName.end(), ' ', '_');

                cguid guid;
                guid.getFromString(drv["guid"].get<std::string>());
                spdlog::debug("ReadConfig: Read level II driver '{}' settings: "
                              "name, path-config, path-driver, guid.",
                              strName);

                if (!m_deviceList.addItem(strName,
                                          drv["path-config"].get<std::string>(),
                                          drv["path-driver"].get<std::string>(),
                                          0,
                                          guid,
                                          VSCP_DRIVER_LEVEL2,
                                          true)) {
                    spdlog::error(
                      "Level II driver not added name={}. Path does not "
                      "exist. - [{}]",
                      strName,
                      drv["path-driver"].get<std::string>());
                }
            }
        }
        else {
            spdlog::debug(
              "ReadConfig: 'drivers.level2' array missing or invalid.");
        }
    }
    else {
        spdlog::debug("ReadConfig: 'drivers' object missing or invalid; no "
                      "drivers loaded.");
    }

    return true;
} // JSON config

///////////////////////////////////////////////////////////////////////////////
//                              Worker threads
///////////////////////////////////////////////////////////////////////////////

///////////////////////////////////////////////////////////////////////////////
// clientMsgWorkerThread
//
// Is there any messages to send from Level II clients. Send it/them to all
// devices/clients except for itself.
//
// Disabled (the loop condition starts with 0): the TCP/IP server thread
// now empties the main receive queue (processMainReceiveQueue in
// tcpipsrv.cpp), so this thread returns at once.
//

void*
clientMsgWorkerThread(void* userdata)
{
    std::list<vscpEvent*>::iterator it;
    vscpEvent* pev = NULL;

    // Must be a valid control object pointer
    CControlObject* pObj = (CControlObject*)userdata;
    if (NULL == pObj) {
        spdlog::error("clientMsgWorkerThread: Invalid control object pointer. "
                      "Terminating clientMsgWorkerThread");
        return NULL;
    }

    // Work on until told to quit
    while (0 && !pObj->shouldClientWorkerThreadQuit()) {

        // Wait for event
        if (!pObj->getClientList().waitEventInMainReceiveQueue(500)) {
            continue;
        }

        // Get event
        if (NULL ==
            (pev = pObj->getClientList().getEventFromClientMainReceiveQueue(
               true))) {
            spdlog::error(
              "clientMsgWorkerThread: No event in output queue (semaphore "
              "sinaled it was triggered but queue was empty).");
            continue;
        }

        // Record new nodes in the discovery table
        pObj->discovery(pev);

        // Send event to all Level II clients (not to ourselves)
        pObj->getClientList().sendEventAllClients(pev, pev->obid);

        // Delete the event - we are done with it
        vscp_deleteEvent_v2(&pev);

    } // while

    return NULL;
}