# CMakeLists.txt
#
# VSCP TCP/IP Daemon — top-level build script.
#
# The daemon compiles selected VSCP common sources from a pinned FetchContent
# checkout.
#
# Configuration is read from a JSON file (vscpd.json).  The XML-based
# vscpd.conf format is no longer used.
#
# Build (Linux/macOS):
#   cmake -B build
#   cmake --build build
#
# Copyright (C) 2000-2026 Ake Hedman and contributors, the VSCP project
# SPDX-License-Identifier: GPL-2.0-only

cmake_minimum_required(VERSION 3.16...3.31)

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/src/version.h" VSCPD_VERSION_MAJOR REGEX "^#define VSCPD_VERSION_MAJOR[ \\t]+([0-9]+)$")
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/src/version.h" VSCPD_VERSION_MINOR REGEX "^#define VSCPD_VERSION_MINOR[ \\t]+([0-9]+)$")
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/src/version.h" VSCPD_VERSION_PATCH REGEX "^#define VSCPD_VERSION_PATCH[ \\t]+([0-9]+)$")
string(REGEX REPLACE "^#define VSCPD_VERSION_(MAJOR|MINOR|PATCH)[ \\t]+" "" VSCPD_VERSION_MAJOR "${VSCPD_VERSION_MAJOR}")
string(REGEX REPLACE "^#define VSCPD_VERSION_(MAJOR|MINOR|PATCH)[ \\t]+" "" VSCPD_VERSION_MINOR "${VSCPD_VERSION_MINOR}")
string(REGEX REPLACE "^#define VSCPD_VERSION_(MAJOR|MINOR|PATCH)[ \\t]+" "" VSCPD_VERSION_PATCH "${VSCPD_VERSION_PATCH}")

project(vscp-tcpip-daemon
    VERSION ${VSCPD_VERSION_MAJOR}.${VSCPD_VERSION_MINOR}.${VSCPD_VERSION_PATCH}
    DESCRIPTION "VSCP TCP/IP Daemon"
    LANGUAGES CXX C)

# ---- C standard ----
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

# ---- C++ standard ----
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Generate position-independent code (-fPIC on Unix)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Build output directories
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/bin")

# ---- Options ----
option(VSCPD_BUILD_TESTS "Build unit tests" OFF)
option(VSCPD_ENABLE_SYSTEMD "Link against libsystemd for sd_notify support" ON)

# ---- System libraries ----
include(GNUInstallDirs)

if(UNIX AND NOT APPLE)
    set(CMAKE_INSTALL_PREFIX "/usr" CACHE PATH "Installation prefix" FORCE)
    set(CMAKE_INSTALL_SYSCONFDIR "/etc" CACHE PATH "System configuration directory" FORCE)
    set(CMAKE_INSTALL_LOCALSTATEDIR "/var" CACHE PATH "State directory" FORCE)
endif()

option(VSCPD_BUILD_MANPAGES "Build and install man pages" ON)
set(VSCPD_PACKAGE_GENERATORS "" CACHE STRING "Semicolon-separated list of CPack generators to enable")

if(DEFINED VSCPD_PACKAGE_GENERATORS AND NOT VSCPD_PACKAGE_GENERATORS)
    set(VSCPD_PACKAGE_GENERATORS "${VSCPD_PACKAGE_GENERATORS}")
endif()

set(VSCP_BUILD_TESTS OFF CACHE BOOL "Build VSCP library tests" FORCE)
set(VSCP_INSTALL OFF CACHE BOOL "Install VSCP helper libraries" FORCE)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)
find_package(EXPAT REQUIRED)
find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)
if(WIN32)
    find_package(unofficial-sodium CONFIG REQUIRED)
    find_package(dlfcn-win32 CONFIG REQUIRED)
    set(VSCPD_SODIUM_TARGET unofficial-sodium::sodium)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBSODIUM REQUIRED IMPORTED_TARGET libsodium)
    set(VSCPD_SODIUM_TARGET PkgConfig::LIBSODIUM)
endif()
# find_package(nlohmann_json 3.11.0 REQUIRED)
# find_package(spdlog 1.15 REQUIRED)


# if (NOT nlohmann_json_FOUND)
#     message(FATAL_ERROR "nlohmann_json not found, install the nlohmann-json development package")
# endif()


# if (NOT spdlog_FOUND)
#     message(FATAL_ERROR "spdlog not found, install the libspdlog development package")
# endif()


include(FetchContent)

set(VSCP_FETCH_CONTENT_OPTIONS)
if(NOT CMAKE_VERSION VERSION_LESS "3.18")
  list(APPEND VSCP_FETCH_CONTENT_OPTIONS SOURCE_SUBDIR "__vscp_sources_only__")
endif()
if(NOT CMAKE_VERSION VERSION_LESS "3.24")
  list(APPEND VSCP_FETCH_CONTENT_OPTIONS DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
endif()

FetchContent_Declare(
  vscp
  # Only a handful of VSCP source files are compiled directly into vscpd, so
  # there is no need to clone the repository. A pinned source tarball avoids
  # fetching ~1.2GB of git history plus ~400MB of submodules that this project
  # never uses.
  # Get URL_HASH
  # curl -sL https://codeload.github.com/grodansparadis/vscp/tar.gz/<commit> | sha256sum
  URL https://codeload.github.com/grodansparadis/vscp/tar.gz/1071f20f5335bfacc96708e138304da9a2678e33
  URL_HASH SHA256=48072258dc476030667bab6559d43c1162b1e2a861eb455144f475b862089d5e
  ${VSCP_FETCH_CONTENT_OPTIONS}
)
# Make the VSCP sources available without adding its standalone library targets
# to this build. The daemon compiles only the VSCP source files listed below.
if(CMAKE_VERSION VERSION_LESS "3.18")
  FetchContent_GetProperties(vscp)
  if(NOT vscp_POPULATED)
    FetchContent_Populate(vscp)
  endif()
else()
  FetchContent_MakeAvailable(vscp)
endif()

FetchContent_Declare(
    mongoose
    GIT_REPOSITORY https://github.com/cesanta/mongoose.git
    GIT_TAG 7.23
)
FetchContent_MakeAvailable(mongoose)

FetchContent_Declare(
    spdlog
    GIT_REPOSITORY https://github.com/gabime/spdlog.git
    GIT_TAG v1.17.0
)
FetchContent_MakeAvailable(spdlog)

FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.12.0
)
FetchContent_MakeAvailable(nlohmann_json)


if(NOT TARGET SQLite3::SQLite3) # CMake < 4.3
  add_library(SQLite3::SQLite3 ALIAS SQLite::SQLite3)
endif()

# ---- Daemon source files ----
set(VSCPD_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/vscpd.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/controlobject.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/tcpipsrv.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/measurement-command.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/interfacelist.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/userlist.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/devicethread.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/devicelist.cpp"    
    "${CMAKE_CURRENT_SOURCE_DIR}/src/clientlist.cpp" 
    "${CMAKE_CURRENT_SOURCE_DIR}/src/vscp-stats-udp.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/vscp_database.cpp"
    "${vscp_SOURCE_DIR}/src/vscp/common/guid.cpp"
    "${vscp_SOURCE_DIR}/src/vscp/common/vscphelper.cpp"
    "${vscp_SOURCE_DIR}/src/vscp/common/vscpdatetime.cpp"
    "${vscp_SOURCE_DIR}/src/vscp/common/vscp-guid-parser.c"
    "${vscp_SOURCE_DIR}/src/common/vscphelper-common.cpp"
    "${vscp_SOURCE_DIR}/src/common/crc.c"
    "${vscp_SOURCE_DIR}/src/common/crc8.c"
    "${vscp_SOURCE_DIR}/src/common/vscp-aes.c"
    "${vscp_SOURCE_DIR}/src/common/vscpmd5.c"
    "${vscp_SOURCE_DIR}/src/common/vscpbase64.c"
    "${vscp_SOURCE_DIR}/src/common/randpassword.cpp"
    "${vscp_SOURCE_DIR}/src/vscp/common/vscphelperlogging.cpp"
    "${vscp_SOURCE_DIR}/src/vscp/common/vscphelperlogging-forward.cpp"
    "${mongoose_SOURCE_DIR}/mongoose.c"
)

if(WIN32)
    list(APPEND VSCPD_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/win32helpers/getopt.c"
    )
endif()

# ---- Build the vscpd executable ----
add_executable(vscpd ${VSCPD_SOURCES})
set_target_properties(vscpd PROPERTIES OUTPUT_NAME "vscpd")
target_compile_definitions(vscpd PRIVATE
    MG_TLS=MG_TLS_OPENSSL
    VSCP_ENABLE_HELPER_LOGGING
    VSCP_HELPER_LOGGING_EXPORTS
    VSCP_HELPER_LOGGING_BACKEND_EXPORTS
)
if(WIN32)
    set_target_properties(vscpd PROPERTIES OUTPUT_NAME "tcpip-vscpd")
endif()

# ---- Build the password-hash utility ----
add_executable(vscp-mkpasswd
    "${CMAKE_CURRENT_SOURCE_DIR}/src/mkpasswd/vscp-mkpasswd.cpp"
)
target_link_libraries(vscp-mkpasswd PRIVATE ${VSCPD_SODIUM_TARGET})

# The daemon headers and third-party imports live under src/daemon.
target_include_directories(vscpd
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
        "${vscp_SOURCE_DIR}/src/common/"
        "${vscp_SOURCE_DIR}/src/vscp/common/"
        "${EXPAT_INCLUDE_DIRS}"
        "${MOSQUITTO_INCLUDE_DIRS}"
        "${CURL_INCLUDE_DIRS}"
        "${mongoose_SOURCE_DIR}/"
        "${spdlog_SOURCE_DIR}/include/"
        "${nlohmann_json_SOURCE_DIR}/include/"
        "${mongoose_SOURCE_DIR}/"
)

if(WIN32)
    target_compile_definitions(vscpd
        PRIVATE
            WIN32_LEAN_AND_MEAN
    )

    target_include_directories(vscpd
        PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/src/win32helpers"
            "${vscp_SOURCE_DIR}/src/vscp/common/win32helpers"
            "${vscp_SOURCE_DIR}/src/common"
            "${vscp_SOURCE_DIR}/src/common/windows"
            "${vscp_SOURCE_DIR}/src/vscp/common"
            "${EXPAT_INCLUDE_DIRS}"
            "${MOSQUITTO_INCLUDE_DIRS}"
            "${CURL_INCLUDE_DIRS}"
            "${mongoose_SOURCE_DIR}"  
            "${spdlog_SOURCE_DIR}/include"
            "${nlohmann_json_SOURCE_DIR}/include"
    )
endif()

target_compile_definitions(vscpd PRIVATE
    USE_IPV6
    USE_WEBSOCKET
    USE_SERVER_STATS
)

target_link_libraries(vscpd
    PRIVATE
        Threads::Threads
        SQLite3::SQLite3
        spdlog
        nlohmann_json
        ${VSCPD_SODIUM_TARGET}
        ${EXPAT_LIBRARIES}
        ${CURL_LIBRARIES}
)

if(WIN32)
    find_package(Threads REQUIRED)
    find_package(PThreads4W CONFIG QUIET)
    if(NOT TARGET PThreads4W::PThreads4W_CXXEXC AND NOT TARGET PThreads4W::PThreads4W)
        find_package(pthread CONFIG QUIET)
    endif()

    if(TARGET PThreads4W::PThreads4W_CXXEXC)
        target_link_libraries(vscpd PRIVATE PThreads4W::PThreads4W_CXXEXC)
    elseif(TARGET PThreads4W::PThreads4W)
        target_link_libraries(vscpd PRIVATE PThreads4W::PThreads4W)
    elseif(TARGET Threads::Threads)
        target_link_libraries(vscpd PRIVATE Threads::Threads)
    elseif(MSVC)
        message(FATAL_ERROR "No usable pthreads target found for MSVC. Install the PThreads4W/pthread dependency (for example via vcpkg) before building.")
    endif()

    target_link_libraries(vscpd PRIVATE iphlpapi netapi32 advapi32)
    target_link_libraries(vscpd PRIVATE dlfcn-win32::dl)

    if(MSVC)
        target_compile_options(vscpd PRIVATE /utf-8)
    endif()

    target_compile_definitions(vscpd
        PRIVATE
            _CRT_SECURE_NO_WARNINGS
            _WINSOCK_DEPRECATED_NO_WARNINGS
            NOMINMAX
            WIN32_LEAN_AND_MEAN)
endif()

if(UNIX AND NOT APPLE)
    find_path(SYSTEMD_INCLUDE_DIR systemd/sd-daemon.h)
    find_library(SYSTEMD_LIBRARY NAMES systemd)
    if(NOT SYSTEMD_INCLUDE_DIR OR NOT SYSTEMD_LIBRARY)
        message(FATAL_ERROR "libsystemd headers and library are required to build vscpd on Linux.")
    endif()

    target_include_directories(vscpd PRIVATE ${SYSTEMD_INCLUDE_DIR})
    target_link_libraries(vscpd PRIVATE ${SYSTEMD_LIBRARY})
endif()

if(VSCPD_BUILD_MANPAGES AND UNIX)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/man/CMakeLists.txt")
        add_subdirectory(man)
    else()
        message(WARNING
            "VSCPD_BUILD_MANPAGES is enabled, but man/CMakeLists.txt is missing; "
            "skipping man-page generation.")
    endif()
endif()


target_link_libraries(vscpd
    PRIVATE
        OpenSSL::SSL
        OpenSSL::Crypto
)

# Platform-specific extra libs
if(UNIX AND NOT APPLE)
    target_link_libraries(vscpd PRIVATE m dl rt)
endif()

# ---- Optional systemd sd_notify support ----
if(VSCPD_ENABLE_SYSTEMD)
    find_package(PkgConfig QUIET)
    if(PKG_CONFIG_FOUND)
        pkg_check_modules(SYSTEMD QUIET libsystemd)
        if(SYSTEMD_FOUND)
            target_compile_definitions(vscpd PRIVATE WITH_SYSTEMD)
            target_link_libraries(vscpd PRIVATE ${SYSTEMD_LIBRARIES})
            target_include_directories(vscpd PRIVATE ${SYSTEMD_INCLUDE_DIRS})
            message(STATUS "vscpd: systemd support enabled")
        else()
            message(STATUS "vscpd: systemd not found, sd_notify disabled")
        endif()
    endif()
endif()

# ---- Install rules ----
include(GNUInstallDirs)

install(TARGETS vscpd
    RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR}
)

# Makes the password hashes for the remoteuser accounts in vscpd.json
install(TARGETS vscp-mkpasswd
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/${PROJECT_NAME}"
)

# Configuration file
if(WIN32)
    install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/install/vscp.key"
        DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/vscp"
        PERMISSIONS OWNER_READ OWNER_WRITE )   # 0600
    
    install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/install/hmac.key"
        DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/vscp"
        PERMISSIONS OWNER_READ OWNER_WRITE )   # 0600
    
    install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/install/windows/vscpd.json_windows_distro"
        DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/vscp"
        RENAME vscpd.json)
    
    install(DIRECTORY install/certs
        DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/vscp"
        FILE_PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ
        DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)
else()
    install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/install/unix/vscpd.json"
        DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/vscp"
    )
    
    install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/install/unix/mimetypes.xml"
        DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/vscp"
    )
    
    install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/install/vscp.key"
        DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/vscp"
        PERMISSIONS OWNER_READ OWNER_WRITE )   # 0600
    
    install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/install/hmac.key"
        DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/vscp"
        PERMISSIONS OWNER_READ OWNER_WRITE )   # 0600

    install(DIRECTORY install/certs
        DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/vscp"
        FILE_PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ
        DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)
            
    install(PROGRAMS
        "${CMAKE_CURRENT_SOURCE_DIR}/install/unix/tcpip-vscpd.init"
        DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/init.d"
        RENAME vscpd
    )
endif()

# The VSCP class and type database. The package scripts copy it to
# /var/lib/vscp, where vscpd and mqttvscpd share it (a file there owned by
# two packages would make them conflict).
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/install/database/vscp_events.sqlite3"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/vscpd/database")

# Man page: man/vscpd.8.md is converted with pandoc in man/CMakeLists.txt

# systemd unit file and the folders the daemon needs (Linux only)
if(UNIX AND NOT APPLE)
    # Type=notify when the daemon tells systemd it is ready (libsystemd found)
    if(SYSTEMD_FOUND)
        set(VSCPD_SYSTEMD_TYPE "notify")
        set(VSCPD_SYSTEMD_NOTIFY "NotifyAccess=main")
    else()
        set(VSCPD_SYSTEMD_TYPE "simple")
        set(VSCPD_SYSTEMD_NOTIFY "")
    endif()
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/service/systemd/vscpd.service.in"
        "${CMAKE_CURRENT_BINARY_DIR}/vscpd.service"
        @ONLY
    )
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/vscpd.service"
        DESTINATION "${CMAKE_INSTALL_PREFIX}/lib/systemd/system"
    )

    # Empty folders: the daemon's home and the driver folders. The package
    # scripts (install/unix/package) set their owner and create the vscp user.
    foreach(VSCPD_DIR
            /var/lib/vscp/vscpd
            /var/lib/vscp/drivers/level1
            /var/lib/vscp/drivers/level2
            /var/log/vscp)
        install(DIRECTORY DESTINATION "${VSCPD_DIR}")
    endforeach()
endif()

# ---- CPack packaging ----
set(CPACK_PACKAGE_NAME             "vscp-tcpip-daemon")
set(CPACK_PACKAGE_VENDOR           "The VSCP project")
set(CPACK_PACKAGE_CONTACT          "info@vscp.org")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "${PROJECT_DESCRIPTION}")
set(CPACK_PACKAGE_DESCRIPTION
    "The VSCP TCP/IP Daemon (vscpd) is the main control centre for the VSCP
(Very Simple Control Protocol) framework. It provides a TCP/IP interface
for connected clients and drivers.")
set(CPACK_PACKAGE_VERSION          "${VSCPD_VERSION_MAJOR}.${VSCPD_VERSION_MINOR}.${VSCPD_VERSION_PATCH}")
set(CPACK_PACKAGE_VERSION_MAJOR    "${VSCPD_VERSION_MAJOR}")
set(CPACK_PACKAGE_VERSION_MINOR    "${VSCPD_VERSION_MINOR}")
set(CPACK_PACKAGE_VERSION_PATCH    "${VSCPD_VERSION_PATCH}")
set(CPACK_PACKAGE_HOMEPAGE_URL     "https://www.vscp.org")
set(CPACK_RESOURCE_FILE_LICENSE    "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
set(CPACK_RESOURCE_FILE_README     "${CMAKE_CURRENT_SOURCE_DIR}/README.md")
set(CPACK_STRIP_FILES              ON)
# Folders in the packages get 0755, whatever the umask of the build
set(CPACK_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS
    OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)

if(UNIX AND NOT APPLE)
    set(CPACK_SET_DESTDIR ON)
endif()

# ---- TGZ / ZIP (universal source-archive fallbacks) ----
set(CPACK_SOURCE_IGNORE_FILES
    "/.git/"
    "/build.*/"
    "/\\\\.cache/"
    "\\\\.swp$"
)

# ---- DEB (Linux) ----
set(CPACK_DEBIAN_PACKAGE_SECTION      "net")
set(CPACK_DEBIAN_PACKAGE_PRIORITY     "optional")
# Let dpkg-shlibdeps compute the exact runtime dependencies for the target
# distribution/architecture (e.g. libssl3 vs libssl3t64) when available.
find_program(VSCPD_DPKG_SHLIBDEPS dpkg-shlibdeps)
if(VSCPD_DPKG_SHLIBDEPS)
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
else()
    set(CPACK_DEBIAN_PACKAGE_DEPENDS
        "libssl3 | libssl1.1")
endif()
set(CPACK_DEBIAN_PACKAGE_SUGGESTS     "mosquitto")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER   "${CPACK_PACKAGE_CONTACT}")
set(CPACK_DEBIAN_FILE_NAME            DEB-DEFAULT)
set(CPACK_DEB_COMPONENT_INSTALL       OFF)
# Create the vscp user and folders, and start the daemon with systemd
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${CMAKE_CURRENT_SOURCE_DIR}/install/unix/package/postinst"
    "${CMAKE_CURRENT_SOURCE_DIR}/install/unix/package/prerm"
    "${CMAKE_CURRENT_SOURCE_DIR}/install/unix/package/postrm"
    "${CMAKE_CURRENT_SOURCE_DIR}/install/unix/package/conffiles")
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION ON)
# Edited configuration and keys survive an upgrade (conffiles above, RPM
# %config(noreplace) below)
set(CPACK_RPM_USER_FILELIST
    "%config(noreplace) /etc/vscp/vscpd.json"
    "%config(noreplace) /etc/vscp/mimetypes.xml"
    "%config(noreplace) /etc/vscp/vscp.key"
    "%config(noreplace) /etc/vscp/hmac.key"
    "%config(noreplace) /etc/init.d/vscpd")

# ---- RPM (Linux) ----
set(CPACK_RPM_PACKAGE_GROUP           "Applications/System")
set(CPACK_RPM_PACKAGE_LICENSE         "GPLv2")
set(CPACK_RPM_PACKAGE_REQUIRES        "openssl-libs")
set(CPACK_RPM_PACKAGE_URL             "${CPACK_PACKAGE_HOMEPAGE_URL}")
set(CPACK_RPM_FILE_NAME               RPM-DEFAULT)
set(CPACK_RPM_POST_INSTALL_SCRIPT_FILE   "${CMAKE_CURRENT_SOURCE_DIR}/install/unix/package/postinst")
set(CPACK_RPM_PRE_UNINSTALL_SCRIPT_FILE  "${CMAKE_CURRENT_SOURCE_DIR}/install/unix/package/prerm")
set(CPACK_RPM_POST_UNINSTALL_SCRIPT_FILE "${CMAKE_CURRENT_SOURCE_DIR}/install/unix/package/postrm")
# The package owns its own folders, not the system ones they are in
set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION
    /var /var/lib /var/log /usr/lib/systemd /usr/lib/systemd/system /etc/init.d)

# ---- NSIS (Windows installer) ----
set(CPACK_NSIS_DISPLAY_NAME           "VSCP TCP/IP Daemon ${VSCPD_VERSION_MAJOR}.${VSCPD_VERSION_MINOR}.${VSCPD_VERSION_PATCH}")
set(CPACK_NSIS_PACKAGE_NAME           "VSCP TCP/IP Daemon")
set(CPACK_NSIS_HELP_LINK              "https://docs.vscp.org/vscpd/")
set(CPACK_NSIS_URL_INFO_ABOUT         "${CPACK_PACKAGE_HOMEPAGE_URL}")
set(CPACK_NSIS_CONTACT                "${CPACK_PACKAGE_CONTACT}")
set(CPACK_NSIS_MODIFY_PATH            ON)
set(CPACK_NSIS_ENABLE_UNINSTALL_BEFORE_INSTALL ON)

# ---- Generator selection ----
if(WIN32)
    set(CPACK_GENERATOR "NSIS;ZIP")
elseif(APPLE)
    # productbuild / drag-drop archive; Homebrew formula is a separate file
    set(CPACK_GENERATOR "TGZ")
else()
    set(CPACK_GENERATOR "DEB;RPM;TGZ")
endif()

include(CPack)

# ---- Tests (optional) ----
if(VSCPD_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
