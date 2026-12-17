// vscp-mkpasswd.cpp : Make Argon2id password hashes for the remoteuser
//                     accounts in the VSCP daemon configuration (vscpd.json).
//
// This file is part of the VSCP (https://www.vscp.org)
//
// Copyright (C) 2000-2026 Ake Hedman, contributors, the VSCP project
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
// Usage:
//   vscp-mkpasswd                       ask for the password (twice, no echo)
//   vscp-mkpasswd PASSWORD              hash PASSWORD (visible in ps/history)
//   echo PASSWORD | vscp-mkpasswd -s    read the password from stdin
//   vscp-mkpasswd --verify HASH         ask for a password, check it
//
// The hash uses the same Argon2id settings as the daemon (libsodium
// "interactive": 64 MiB, about 0.1 s), so a login on a small board does not
// need more memory than the daemon itself uses for hashes.

#include <sodium.h>

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>

#ifdef _WIN32
#include <conio.h>
#include <io.h>
#define isatty _isatty
#define fileno _fileno
#else
#include <termios.h>
#include <unistd.h>
#endif

#include "../version.h"

namespace {

constexpr unsigned long long OPS_LIMIT = crypto_pwhash_OPSLIMIT_INTERACTIVE;
constexpr size_t MEM_LIMIT             = crypto_pwhash_MEMLIMIT_INTERACTIVE;

void
usage(const char *prog)
{
  std::cout << "Usage: " << prog << " [options] [password]\n"
            << "\n"
            << "Make an Argon2id hash of a password for the \"password\" field of a\n"
            << "remoteuser account in the VSCP daemon configuration (vscpd.json).\n"
            << "Without a password argument the password is asked for (twice, not shown).\n"
            << "\n"
            << "Options:\n"
            << "  -s, --stdin        read the password from the first line of stdin\n"
            << "  -c, --verify HASH  check a password against HASH instead of making one\n"
            << "  -h, --help         show this help\n"
            << "  -V, --version      show the version\n"
            << "\n"
            << "Exit status: 0 ok (or password matches), 1 error, 2 usage error,\n"
            << "3 password does not match (--verify).\n";
}

// Read one line from the terminal without echo. Returns false on EOF/error.
bool
readHidden(const char *prompt, std::string &out)
{
  out.clear();
  std::fputs(prompt, stderr);
  std::fflush(stderr);
#ifdef _WIN32
  int ch;
  while ((ch = _getch()) != '\r' && ch != '\n' && ch != EOF) {
    if (ch == '\b') {
      if (!out.empty()) out.pop_back();
    }
    else {
      out.push_back(static_cast<char>(ch));
    }
  }
  std::fputs("\n", stderr);
  return true;
#else
  struct termios oldt;
  bool restore = false;
  if (0 == tcgetattr(STDIN_FILENO, &oldt)) {
    struct termios newt = oldt;
    newt.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    restore = (0 == tcsetattr(STDIN_FILENO, TCSAFLUSH, &newt));
  }
  bool ok = static_cast<bool>(std::getline(std::cin, out));
  if (restore) {
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &oldt);
  }
  std::fputs("\n", stderr);
  return ok;
#endif
}

bool
readStdin(std::string &out)
{
  if (!std::getline(std::cin, out)) {
    return false;
  }
  if (!out.empty() && out.back() == '\r') {
    out.pop_back();
  }
  return true;
}

void
wipe(std::string &s)
{
  if (!s.empty()) {
    sodium_memzero(&s[0], s.size());
  }
  s.clear();
}

} // namespace

int
main(int argc, char *argv[])
{
  bool fromStdin = false;
  std::string verifyHash;
  std::string password;
  bool havePassword = false;

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "-h" || arg == "--help") {
      usage(argv[0]);
      return 0;
    }
    else if (arg == "-V" || arg == "--version") {
      std::cout << "vscp-mkpasswd " << VSCPD_VERSION_STRING << "\n";
      return 0;
    }
    else if (arg == "-s" || arg == "--stdin") {
      fromStdin = true;
    }
    else if (arg == "-c" || arg == "--verify") {
      if (++i >= argc) {
        std::cerr << argv[0] << ": " << arg << " needs a hash\n";
        return 2;
      }
      verifyHash = argv[i];
    }
    else if (arg == "--") {
      if (i + 1 < argc) {
        password     = argv[i + 1];
        havePassword = true;
      }
      break;
    }
    else if (!arg.empty() && arg[0] == '-' && arg.size() > 1) {
      std::cerr << argv[0] << ": unknown option " << arg << "\n";
      usage(argv[0]);
      return 2;
    }
    else if (!havePassword) {
      password     = arg;
      havePassword = true;
    }
    else {
      std::cerr << argv[0] << ": give at most one password\n";
      return 2;
    }
  }

  if (sodium_init() < 0) {
    std::cerr << argv[0] << ": libsodium could not be initialized\n";
    return 1;
  }

  if (!havePassword) {
    if (fromStdin || !isatty(fileno(stdin))) {
      if (!readStdin(password)) {
        std::cerr << argv[0] << ": no password on stdin\n";
        return 1;
      }
    }
    else {
      if (!readHidden("Password: ", password)) {
        return 1;
      }
      if (verifyHash.empty()) {
        std::string again;
        if (!readHidden("Password again: ", again)) {
          wipe(password);
          return 1;
        }
        const bool same = (again == password);
        wipe(again);
        if (!same) {
          wipe(password);
          std::cerr << argv[0] << ": the passwords are not the same\n";
          return 1;
        }
      }
    }
  }

  if (password.empty()) {
    std::cerr << argv[0] << ": the password is empty (the daemon ignores "
                 "accounts with an empty password)\n";
    return 1;
  }

  if (!verifyHash.empty()) {
    const bool match = (0 == crypto_pwhash_str_verify(verifyHash.c_str(),
                                                      password.c_str(),
                                                      password.size()));
    wipe(password);
    std::cout << (match ? "Password matches\n" : "Password does not match\n");
    return match ? 0 : 3;
  }

  char out[crypto_pwhash_STRBYTES];
  const int rv = crypto_pwhash_str_alg(out,
                                       password.c_str(),
                                       password.size(),
                                       OPS_LIMIT,
                                       MEM_LIMIT,
                                       crypto_pwhash_ALG_ARGON2ID13);
  wipe(password);
  if (0 != rv) {
    std::cerr << argv[0] << ": hashing failed (out of memory?)\n";
    return 1;
  }
  std::cout << out << "\n";
  return 0;
}
