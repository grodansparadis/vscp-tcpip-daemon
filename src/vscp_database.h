// vscp_database.h
//
// The databases the VSCP daemon (vscpd) and the VSCP MQTT daemon (mqttvscpd)
// share, by default in /var/lib/vscp:
//
//   classtypedb  vscp_events.sqlite3  VSCP classes and types (read only),
//                                     from https://www.vscp.org/events
//   maindb       vscp.sqlite3         the daemons' own data. Today the
//                                     "discovery" table: every GUID seen in
//                                     an event, with the time it was first
//                                     seen.
//
// This file is the same in vscp-tcpip-daemon and vscp-mqtt-daemon. Change
// both when you change one.
//
// This file is part of the VSCP (https://www.vscp.org)
//
// The MIT License (MIT)
//
// Copyright © 2000-2026 Ake Hedman, the VSCP project
// <info@vscp.org>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//

#ifndef VSCP_DATABASE_H
#define VSCP_DATABASE_H

#include <cstdint>
#include <map>
#include <mutex>
#include <string>

#include <sqlite3.h>

/// Default paths, shared by vscpd and mqttvscpd
#ifdef WIN32
#define VSCP_DEFAULT_CLASSTYPE_DB "C:\\ProgramData\\vscp\\vscp_events.sqlite3"
#define VSCP_DEFAULT_MAIN_DB      "C:\\ProgramData\\vscp\\vscp.sqlite3"
#else
#define VSCP_DEFAULT_CLASSTYPE_DB "/var/lib/vscp/vscp_events.sqlite3"
#define VSCP_DEFAULT_MAIN_DB      "/var/lib/vscp/vscp.sqlite3"
#endif

class CVscpDatabase {

  public:
    CVscpDatabase();
    ~CVscpDatabase();

    /*!
        Read the class and type tokens from the class/type database
        (classtypedb). The maps are cleared first.
        @param path Path to vscp_events.sqlite3. Empty: nothing is read.
        @return true if the tokens were read.
    */
    static bool loadClassTypes(const std::string& path,
                               std::map<uint16_t, std::string>& classId2Token,
                               std::map<std::string, uint16_t>& classToken2Id,
                               std::map<uint32_t, std::string>& typeId2Token,
                               std::map<std::string, uint32_t>& typeToken2Id);

    /*!
        Open the main database (maindb), create it and its tables if they are
        missing, read the known (discovered) nodes and add the daemon itself
        to them. Both daemons may have the file open at the same time.
        @param path Path to vscp.sqlite3. Empty: the database is not used.
        @param srvguid GUID of the daemon as a string.
        @param name Name of the daemon in the discovery table.
        @param description Description of the daemon in the discovery table.
        @return true if the database is open.
    */
    bool openMainDb(const std::string& path,
                    const std::string& srvguid,
                    const std::string& name,
                    const std::string& description);

    /// Close the main database
    void close(void);

    /// True if the main database is open
    bool isOpen(void) const { return (nullptr != m_db); };

    /*!
        Record a GUID seen in an event in the discovery table.
        Thread safe: called for every event, from several threads.
        @param guid The GUID as a string.
        @param isoTime Set to the time the node was recorded (new nodes).
        @return 1 if the node is new and was recorded, 0 if it was known
                (also when the other daemon recorded it first), -1 on error
                or when the database is not open.
    */
    int discover(const std::string& guid, std::string& isoTime);

    /// Number of known (discovered) nodes
    size_t getKnownCount(void);

    /// Name of a known node, empty if the node is unknown
    std::string getKnownName(const std::string& guid);

    /// The open database handle (nullptr if not open)
    sqlite3* getHandle(void) { return m_db; };

  private:
    bool createTables(void);
    int insertNode(const std::string& guid,
                   const std::string& name,
                   const std::string& description,
                   std::string& isoTime);

    sqlite3* m_db;

    /// Protects m_db and m_knownNodes
    std::mutex m_mutex;

    /// GUID -> name of every node in the discovery table
    std::map<std::string, std::string> m_knownNodes;
};

#endif // VSCP_DATABASE_H
