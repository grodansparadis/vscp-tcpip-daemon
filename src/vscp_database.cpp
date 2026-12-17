// vscp_database.cpp
//
// The databases the VSCP daemon (vscpd) and the VSCP MQTT daemon (mqttvscpd)
// share. See vscp_database.h.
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

#include "vscp_database.h"

#include <ctime>

#include <spdlog/spdlog.h>

// Wait this long for the other daemon to release a lock on the shared file
#define VSCP_DB_BUSY_TIMEOUT_MS 5000

///////////////////////////////////////////////////////////////////////////////
// isoTimeNow
//
// Current UTC time as YYYY-MM-DDTHH:MM:SSZ
//

static std::string
isoTimeNow(void)
{
    char buf[32];
    time_t now = time(nullptr);
    struct tm tmval;
#ifdef WIN32
    gmtime_s(&tmval, &now);
#else
    gmtime_r(&now, &tmval);
#endif
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tmval);
    return std::string(buf);
}

///////////////////////////////////////////////////////////////////////////////
// columnText
//

static std::string
columnText(sqlite3_stmt* pStmt, int col)
{
    const unsigned char* p = sqlite3_column_text(pStmt, col);
    return (nullptr == p) ? std::string() : std::string((const char*) p);
}

///////////////////////////////////////////////////////////////////////////////
// CVscpDatabase
//

CVscpDatabase::CVscpDatabase()
  : m_db(nullptr)
{
    ;
}

CVscpDatabase::~CVscpDatabase()
{
    close();
}

///////////////////////////////////////////////////////////////////////////////
// loadClassTypes
//

bool
CVscpDatabase::loadClassTypes(const std::string& path,
                              std::map<uint16_t, std::string>& classId2Token,
                              std::map<std::string, uint16_t>& classToken2Id,
                              std::map<uint32_t, std::string>& typeId2Token,
                              std::map<std::string, uint32_t>& typeToken2Id)
{
    if (path.empty()) {
        return false;
    }

    classId2Token.clear();
    classToken2Id.clear();
    typeId2Token.clear();
    typeToken2Id.clear();

    sqlite3* db = nullptr;
    if (SQLITE_OK != sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr)) {
        spdlog::error("Database: Unable to open the VSCP class and type database {}: {}. "
                      "Class and type tokens are not available. Get it with "
                      "'download-event-db' or from https://www.vscp.org/events/vscp_events.sqlite3",
                      path,
                      (nullptr != db) ? sqlite3_errmsg(db) : "out of memory");
        sqlite3_close(db); // A handle is allocated even when open fails
        return false;
    }

    sqlite3_stmt* pStmt = nullptr;
    int rv;

    if (SQLITE_OK != (rv = sqlite3_prepare_v2(db, "SELECT class,token FROM vscp_class", -1, &pStmt, nullptr))) {
        spdlog::error("Database: Unable to read the classes from {}: {} {}", path, rv, sqlite3_errmsg(db));
        sqlite3_close(db);
        return false;
    }
    while (SQLITE_ROW == sqlite3_step(pStmt)) {
        uint16_t vscp_class      = (uint16_t) sqlite3_column_int(pStmt, 0);
        std::string token        = columnText(pStmt, 1);
        classId2Token[vscp_class] = token;
        classToken2Id[token]      = vscp_class;
    }
    sqlite3_finalize(pStmt);

    if (SQLITE_OK !=
        (rv = sqlite3_prepare_v2(db, "SELECT type,link_to_class,token FROM vscp_type", -1, &pStmt, nullptr))) {
        spdlog::error("Database: Unable to read the types from {}: {} {}", path, rv, sqlite3_errmsg(db));
        sqlite3_close(db);
        return false;
    }
    while (SQLITE_ROW == sqlite3_step(pStmt)) {
        uint32_t vscp_type     = (uint32_t) sqlite3_column_int(pStmt, 0);
        uint32_t link_to_class = (uint32_t) sqlite3_column_int(pStmt, 1);
        std::string token      = columnText(pStmt, 2);
        typeId2Token[(link_to_class << 16) + vscp_type] = token;
        typeToken2Id[token]                             = (link_to_class << 16) + vscp_type;
    }
    sqlite3_finalize(pStmt);
    sqlite3_close(db);

    spdlog::info("Database: Read {} classes and {} types from {}",
                 classId2Token.size(),
                 typeId2Token.size(),
                 path);
    return true;
}

///////////////////////////////////////////////////////////////////////////////
// createTables
//
// The tables are created only if they are missing, so a database the other
// daemon created is used as it is.
//

bool
CVscpDatabase::createTables(void)
{
    const char* psql = "CREATE TABLE IF NOT EXISTS \"discovery\" ("
                       "\"id\" INTEGER PRIMARY KEY AUTOINCREMENT UNIQUE,"
                       "\"date\" TEXT,"
                       "\"guid\" TEXT UNIQUE,"
                       "\"name\" TEXT,"
                       "\"description\" TEXT);"
                       "CREATE INDEX IF NOT EXISTS \"idxguid\" ON \"discovery\" (\"guid\");"
                       "CREATE INDEX IF NOT EXISTS \"idxname\" ON \"discovery\" (\"name\");";

    char* pErrMsg = nullptr;
    if (SQLITE_OK != sqlite3_exec(m_db, psql, nullptr, nullptr, &pErrMsg)) {
        spdlog::error("Database: Unable to create the discovery table: {}",
                      (nullptr != pErrMsg) ? pErrMsg : "unknown error");
        sqlite3_free(pErrMsg);
        return false;
    }
    return true;
}

///////////////////////////////////////////////////////////////////////////////
// insertNode
//
// Must be called with m_mutex held. Returns 1 if the node was added, 0 if it
// was already in the table, -1 on error.
//

int
CVscpDatabase::insertNode(const std::string& guid,
                          const std::string& name,
                          const std::string& description,
                          std::string& isoTime)
{
    sqlite3_stmt* pStmt = nullptr;
    int rv;

    isoTime = isoTimeNow();

    if (SQLITE_OK != (rv = sqlite3_prepare_v2(m_db,
                                              "INSERT OR IGNORE INTO \"discovery\" "
                                              "(date, guid, name, description) VALUES (?,?,?,?)",
                                              -1,
                                              &pStmt,
                                              nullptr))) {
        spdlog::error("Database: Unable to prepare the discovery insert: {} {}", rv, sqlite3_errmsg(m_db));
        return -1;
    }

    sqlite3_bind_text(pStmt, 1, isoTime.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(pStmt, 2, guid.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(pStmt, 3, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(pStmt, 4, description.c_str(), -1, SQLITE_TRANSIENT);

    rv = sqlite3_step(pStmt);
    sqlite3_finalize(pStmt);

    if (SQLITE_DONE != rv) {
        spdlog::error("Database: Unable to add node {} to the discovery table: {} {}",
                      guid,
                      rv,
                      sqlite3_errmsg(m_db));
        return -1;
    }

    // No change: the node was already there (perhaps added by the other daemon)
    return (sqlite3_changes(m_db) > 0) ? 1 : 0;
}

///////////////////////////////////////////////////////////////////////////////
// openMainDb
//

bool
CVscpDatabase::openMainDb(const std::string& path,
                          const std::string& srvguid,
                          const std::string& name,
                          const std::string& description)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    if (path.empty()) {
        spdlog::info("Database: No main database (maindb) configured, discovery is not used.");
        return false;
    }

    if (nullptr != m_db) {
        sqlite3_close(m_db);
        m_db = nullptr;
    }
    m_knownNodes.clear();

    if (SQLITE_OK != sqlite3_open(path.c_str(), &m_db)) {
        spdlog::error("Database: Unable to open or create the main database {}: {}. "
                      "Discovery is not used. Check that the folder exists and that "
                      "the daemon's user may write to it.",
                      path,
                      (nullptr != m_db) ? sqlite3_errmsg(m_db) : "out of memory");
        sqlite3_close(m_db);
        m_db = nullptr;
        return false;
    }

    // Both daemons use the file; wait for a lock instead of failing
    sqlite3_busy_timeout(m_db, VSCP_DB_BUSY_TIMEOUT_MS);

    if (!createTables()) {
        sqlite3_close(m_db);
        m_db = nullptr;
        return false;
    }

    // Read the known nodes
    sqlite3_stmt* pStmt = nullptr;
    int rv;
    if (SQLITE_OK != (rv = sqlite3_prepare_v2(m_db, "SELECT guid,name FROM discovery", -1, &pStmt, nullptr))) {
        spdlog::error("Database: Unable to read the discovery table: {} {}", rv, sqlite3_errmsg(m_db));
    }
    else {
        while (SQLITE_ROW == sqlite3_step(pStmt)) {
            m_knownNodes[columnText(pStmt, 0)] = columnText(pStmt, 1);
        }
        sqlite3_finalize(pStmt);
    }

    // The daemon itself is a known node
    std::string isoTime;
    if (!srvguid.empty() && (1 == insertNode(srvguid, name, description, isoTime))) {
        m_knownNodes[srvguid] = name;
    }
    else if (!srvguid.empty() && (m_knownNodes.end() == m_knownNodes.find(srvguid))) {
        m_knownNodes[srvguid] = name;
    }

    spdlog::info("Database: Main database {} open, {} known nodes.", path, m_knownNodes.size());
    return true;
}

///////////////////////////////////////////////////////////////////////////////
// close
//

void
CVscpDatabase::close(void)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (nullptr != m_db) {
        sqlite3_close(m_db);
        m_db = nullptr;
    }
}

///////////////////////////////////////////////////////////////////////////////
// discover
//

int
CVscpDatabase::discover(const std::string& guid, std::string& isoTime)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    if (nullptr == m_db) {
        return -1;
    }

    // Known already: nothing to do (the common case, no database access)
    if (m_knownNodes.end() != m_knownNodes.find(guid)) {
        return 0;
    }

    int rv = insertNode(guid, "discovered", "", isoTime);
    if (rv >= 0) {
        m_knownNodes[guid] = "discovered";
    }
    return rv;
}

///////////////////////////////////////////////////////////////////////////////
// getKnownCount
//

size_t
CVscpDatabase::getKnownCount(void)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_knownNodes.size();
}

///////////////////////////////////////////////////////////////////////////////
// getKnownName
//

std::string
CVscpDatabase::getKnownName(const std::string& guid)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_knownNodes.find(guid);
    return (m_knownNodes.end() == it) ? std::string() : it->second;
}
