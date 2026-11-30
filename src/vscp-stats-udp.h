// vscp-stats-udp.h
//
// This file is part of the VSCP (https://www.vscp.org)
//
// The MIT License (MIT)
//
// Copyright © 2000-2026 Ake Hedman, the VSCP project <info@vscp.org>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//

#ifndef VSCP_STATS_UDP_H
#define VSCP_STATS_UDP_H

#include <nlohmann/json.hpp>

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

/*!
  Statistics over UDP

  When enabled (with a command line switch) the daemon sends one JSON
  datagram to each collector when something happens: a connection is made
  or closed. Nothing is sent when it is not enabled. Every datagram has

    "vscp-stats"  Format version (1)
    "seq"         Sequence number, counts from 1 per daemon start
    "time"        UTC time, ISO 8601 with milliseconds
    "daemon"      Daemon name, e.g. "vscp-tcpip-daemon"
    "version"     Daemon version
    "host"        Host name of the server
    "event"       What happened, e.g. "connect" or "disconnect"

  and the fields of the event. The datagrams are plain JSON; send them to a
  collector on a trusted network (they hold addresses and user names).

  Sending never blocks and errors are only logged, so a missing collector
  does not affect the daemon. The class is thread safe.
*/
class CStatsUdp {

public:
  CStatsUdp();
  ~CStatsUdp();

  CStatsUdp(const CStatsUdp&)            = delete;
  CStatsUdp& operator=(const CStatsUdp&) = delete;

  /*!
    Name and version put in every datagram
  */
  void setDaemon(const std::string& name, const std::string& version);

  /*!
    Add a collector
    @param target "host:port", "a.b.c.d:port" or "[ipv6]:port"
    @param err Set to a message on failure
    @return true if the collector was added (the host name is resolved now)
  */
  bool addTarget(const std::string& target, std::string& err);

  /// True if at least one collector is set
  bool isEnabled(void) const { return !m_targets.empty(); }

  /*!
    Send an event to all collectors. The common fields are added.
    @param event Event name ("connect", "disconnect", ...)
    @param fields Fields of the event (a JSON object)
  */
  void send(const std::string& event, const nlohmann::json& fields);

  /// UTC time as ISO 8601 with milliseconds (also used for "connected-at")
  static std::string isoTime(int64_t msSinceEpoch);

  /// Milliseconds since the epoch, now
  static int64_t nowMs(void);

private:
  struct Target {
    std::string text;            ///< As given on the command line
    std::vector<uint8_t> addr;   ///< sockaddr of the collector
    int family;                  ///< AF_INET or AF_INET6
  };

  std::mutex m_mutex;
  std::vector<Target> m_targets;
  std::string m_daemon;
  std::string m_version;
  std::string m_host;
  uint64_t m_seq;

  /// One socket per address family, -1 / INVALID_SOCKET until needed
  intptr_t m_sock4;
  intptr_t m_sock6;
};

#endif // VSCP_STATS_UDP_H
