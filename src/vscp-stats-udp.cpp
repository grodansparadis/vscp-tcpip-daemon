// vscp-stats-udp.cpp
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

#ifdef WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "vscp-stats-udp.h"

#include <spdlog/spdlog.h>

#include <chrono>
#include <cstring>
#include <ctime>

namespace {

#ifdef WIN32
using socket_t                  = SOCKET;
const intptr_t NO_SOCKET        = static_cast<intptr_t>(INVALID_SOCKET);
#else
using socket_t                  = int;
const intptr_t NO_SOCKET        = -1;
#endif

void
closeSocket(intptr_t sock)
{
  if (NO_SOCKET == sock) {
    return;
  }
#ifdef WIN32
  closesocket(static_cast<socket_t>(sock));
#else
  close(static_cast<socket_t>(sock));
#endif
}

/// Non-blocking UDP socket for a family, NO_SOCKET on failure
intptr_t
openSocket(int family)
{
  socket_t sock = socket(family, SOCK_DGRAM, IPPROTO_UDP);
#ifdef WIN32
  if (INVALID_SOCKET == sock) {
    return NO_SOCKET;
  }
  u_long nonBlocking = 1;
  ioctlsocket(sock, FIONBIO, &nonBlocking);
#else
  if (sock < 0) {
    return NO_SOCKET;
  }
  int flags = fcntl(sock, F_GETFL, 0);
  if (flags >= 0) {
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);
  }
  fcntl(sock, F_SETFD, FD_CLOEXEC);
#endif
  return static_cast<intptr_t>(sock);
}

} // namespace

///////////////////////////////////////////////////////////////////////////////
// CStatsUdp
//

CStatsUdp::CStatsUdp()
  : m_daemon("vscp-daemon")
  , m_seq(0)
  , m_sock4(NO_SOCKET)
  , m_sock6(NO_SOCKET)
{
#ifdef WIN32
  WSADATA data;
  WSAStartup(MAKEWORD(2, 2), &data); // Counted, matched in the destructor
#endif
  char name[256] = "";
  if (0 == gethostname(name, sizeof(name) - 1)) {
    m_host = name;
  }
}

CStatsUdp::~CStatsUdp()
{
  closeSocket(m_sock4);
  closeSocket(m_sock6);
#ifdef WIN32
  WSACleanup();
#endif
}

///////////////////////////////////////////////////////////////////////////////
// setDaemon
//

void
CStatsUdp::setDaemon(const std::string& name, const std::string& version)
{
  std::lock_guard<std::mutex> lock(m_mutex);
  m_daemon  = name;
  m_version = version;
}

///////////////////////////////////////////////////////////////////////////////
// addTarget
//

bool
CStatsUdp::addTarget(const std::string& target, std::string& err)
{
  // host:port or [ipv6]:port
  std::string host;
  std::string port;
  if (!target.empty() && '[' == target[0]) {
    const size_t end = target.find(']');
    if ((std::string::npos == end) || (end + 1 >= target.size()) || (':' != target[end + 1])) {
      err = "expected [address]:port";
      return false;
    }
    host = target.substr(1, end - 1);
    port = target.substr(end + 2);
  }
  else {
    const size_t colon = target.rfind(':');
    if ((std::string::npos == colon) || (target.find(':') != colon)) {
      err = "expected host:port (use [address]:port for IPv6)";
      return false;
    }
    host = target.substr(0, colon);
    port = target.substr(colon + 1);
  }
  if (host.empty() || port.empty() || (port.size() > 5) ||
      (port.find_first_not_of("0123456789") != std::string::npos) || (std::stoul(port) == 0) ||
      (std::stoul(port) > 65535)) {
    err = "expected host:port with a port 1-65535";
    return false;
  }

  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family   = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  struct addrinfo* result = nullptr;
  const int rv            = getaddrinfo(host.c_str(), port.c_str(), &hints, &result);
  if ((0 != rv) || (nullptr == result)) {
    err = std::string("cannot resolve ") + host + ": " + gai_strerror(rv);
    return false;
  }

  Target t;
  t.text   = target;
  t.family = result->ai_family;
  t.addr.assign(reinterpret_cast<const uint8_t*>(result->ai_addr),
                reinterpret_cast<const uint8_t*>(result->ai_addr) + result->ai_addrlen);
  freeaddrinfo(result);

  std::lock_guard<std::mutex> lock(m_mutex);
  intptr_t& sock = (AF_INET6 == t.family) ? m_sock6 : m_sock4;
  if (NO_SOCKET == sock) {
    sock = openSocket(t.family);
    if (NO_SOCKET == sock) {
      err = "cannot create a UDP socket";
      return false;
    }
  }
  m_targets.push_back(std::move(t));
  return true;
}

///////////////////////////////////////////////////////////////////////////////
// nowMs / isoTime
//

int64_t
CStatsUdp::nowMs(void)
{
  return std::chrono::duration_cast<std::chrono::milliseconds>(
           std::chrono::system_clock::now().time_since_epoch())
    .count();
}

std::string
CStatsUdp::isoTime(int64_t msSinceEpoch)
{
  const time_t seconds = static_cast<time_t>(msSinceEpoch / 1000);
  struct tm tmUtc;
#ifdef WIN32
  gmtime_s(&tmUtc, &seconds);
#else
  gmtime_r(&seconds, &tmUtc);
#endif
  char buf[40];
  snprintf(buf,
           sizeof(buf),
           "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
           tmUtc.tm_year + 1900,
           tmUtc.tm_mon + 1,
           tmUtc.tm_mday,
           tmUtc.tm_hour,
           tmUtc.tm_min,
           tmUtc.tm_sec,
           static_cast<int>(msSinceEpoch % 1000));
  return buf;
}

///////////////////////////////////////////////////////////////////////////////
// send
//

void
CStatsUdp::send(const std::string& event, const nlohmann::json& fields)
{
  if (m_targets.empty()) {
    return;
  }

  std::lock_guard<std::mutex> lock(m_mutex);

  nlohmann::json msg;
  msg["vscp-stats"] = 1;
  msg["seq"]        = ++m_seq;
  msg["time"]       = isoTime(nowMs());
  msg["daemon"]     = m_daemon;
  msg["version"]    = m_version;
  msg["host"]       = m_host;
  msg["event"]      = event;
  if (fields.is_object()) {
    for (auto it = fields.begin(); it != fields.end(); ++it) {
      msg[it.key()] = it.value();
    }
  }

  std::string data;
  try {
    data = msg.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
  }
  catch (const nlohmann::json::exception& ex) {
    spdlog::warn("Statistics: cannot encode the {} datagram: {}", event, ex.what());
    return;
  }

  for (const Target& t : m_targets) {
    const intptr_t sock = (AF_INET6 == t.family) ? m_sock6 : m_sock4;
#ifdef WIN32
    const int sent = sendto(static_cast<socket_t>(sock),
                            data.data(),
                            static_cast<int>(data.size()),
                            0,
                            reinterpret_cast<const struct sockaddr*>(t.addr.data()),
                            static_cast<int>(t.addr.size()));
#else
    const ssize_t sent = sendto(static_cast<socket_t>(sock),
                                data.data(),
                                data.size(),
                                MSG_DONTWAIT,
                                reinterpret_cast<const struct sockaddr*>(t.addr.data()),
                                static_cast<socklen_t>(t.addr.size()));
#endif
    if (sent < 0) {
      spdlog::debug("Statistics: sending to {} failed", t.text);
    }
  }
}
