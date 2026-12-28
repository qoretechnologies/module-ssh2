cmake_minimum_required(VERSION 3.5...3.31)

project(qore-ssh2-module VERSION 2.2.0)

include(CheckCXXCompilerFlag)
include(CheckCXXSymbolExists)
include(CheckIncludeFileCXX)

find_package(Qore 3.0 REQUIRED)
list(APPEND QORE_DOXYGEN_MODULES DataProvider ConnectionProvider)
option(QORE_SSH2_STRICT_DOCS "Fail SSH2 documentation builds on warnings" OFF)
find_package(OpenSSL REQUIRED)

if(WIN32 OR MSYS OR MINGW)
    set(CMAKE_MODULE_PATH ${CMAKE_SOURCE_DIR}/cmake)
    if (DEFINED ENV{LIBSSH2_LIBRARY})
        set(LIBSSH2_LIBRARY $ENV{LIBSSH2_LIBRARY})
    endif()
    find_package(LibSSH2 REQUIRED)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBSSH2 REQUIRED libssh2>=1.1)
endif()

set(CMAKE_THREAD_PREFER_PTHREAD ON)
set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)
if(CMAKE_USE_PTHREADS_INIT)
    message(STATUS "Found POSIX Threads: TRUE")
else()
    message(STATUS "Found POSIX Threads: FALSE")
    message(FATAL_ERROR "POSIX threads do not seem to be supported on this platform, aborting")
endif()

include_directories(${LIBSSH2_INCLUDE_DIRS})
include_directories(${OPENSSL_INCLUDE_DIR})
include_directories(${CMAKE_SOURCE_DIR}/src)

check_include_file_cxx(arpa/inet.h HAVE_ARPA_INET_H)
check_include_file_cxx(pwd.h HAVE_PWD_H)
check_include_file_cxx(stdint.h HAVE_STDINT_H)
check_include_file_cxx(sys/socket.h HAVE_SYS_SOCKET_H)
check_include_file_cxx(sys/time.h HAVE_SYS_TIME_H)
check_include_file_cxx(unistd.h HAVE_UNISTD_H)

# Check for C++17; the public Qore poll operation headers require it
include(CheckCXXCompilerFlag)
CHECK_CXX_COMPILER_FLAG("-std=c++17" COMPILER_SUPPORTS_CXX17)
if(COMPILER_SUPPORTS_CXX17)
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -std=c++17")
else()
    message(FATAL_ERROR "The compiler ${CMAKE_CXX_COMPILER} has no C++17 support. Please use a different C++ compiler.")
endif()

set(CMAKE_REQUIRED_INCLUDES ${LIBSSH2_INCLUDE_DIRS})
set(CMAKE_REQUIRED_LIBRARIES ${LIBSSH2_LDFLAGS})
check_cxx_symbol_exists(libssh2_session_handshake libssh2.h HAVE_LIBSSH2_SESSION_HANDSHAKE)
check_cxx_symbol_exists(libssh2_keepalive_config libssh2.h HAVE_LIBSSH2_KEEPALIVE_CONFIG)
check_cxx_symbol_exists(libssh2_agent_set_identity_path libssh2.h HAVE_LIBSSH2_AGENT_SET_IDENTITY_PATH)
check_cxx_symbol_exists(libssh2_userauth_publickey_frommemory libssh2.h HAVE_LIBSSH2_PUBLICKEY_FROMMEMORY)
check_cxx_symbol_exists(libssh2_session_supported_algs libssh2.h HAVE_LIBSSH2_SUPPORTED_ALGS)
check_cxx_symbol_exists(libssh2_channel_signal_ex libssh2.h HAVE_LIBSSH2_CHANNEL_SIGNAL_EX)
check_cxx_symbol_exists(libssh2_channel_request_auth_agent libssh2.h HAVE_LIBSSH2_CHANNEL_REQUEST_AUTH_AGENT)
check_cxx_symbol_exists(libssh2_channel_direct_streamlocal_ex libssh2.h HAVE_LIBSSH2_CHANNEL_DIRECT_STREAMLOCAL)
check_cxx_symbol_exists(libssh2_session_banner_get libssh2.h HAVE_LIBSSH2_SERVER_BANNER)
check_cxx_symbol_exists(libssh2_sftp_posix_rename_ex libssh2_sftp.h HAVE_LIBSSH2_POSIX_RENAME)
check_cxx_symbol_exists(libssh2_sftp_statvfs libssh2_sftp.h HAVE_LIBSSH2_SFTP_STATVFS)
check_cxx_symbol_exists(libssh2_scp_send64 libssh2.h HAVE_LIBSSH2_SCP_SEND64)
check_cxx_symbol_exists(libssh2_scp_recv2 libssh2.h HAVE_LIBSSH2_SCP_RECV2)
check_cxx_symbol_exists(libssh2_trace libssh2.h HAVE_LIBSSH2_TRACE)
check_cxx_symbol_exists(libssh2_channel_forward_listen_ex libssh2.h HAVE_LIBSSH2_FORWARD_LISTEN)
check_cxx_symbol_exists(libssh2_channel_get_exit_signal libssh2.h HAVE_LIBSSH2_GET_EXIT_SIGNAL)
unset(CMAKE_REQUIRED_INCLUDES)
unset(CMAKE_REQUIRED_LIBRARIES)

check_cxx_compiler_flag(-fvisibility=hidden HAVE_GCC_VISIBILITY)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_definitions(-D_GNU_SOURCE)
endif()

configure_file(${CMAKE_SOURCE_DIR}/cmake/config.h.cmake
               ${CMAKE_BINARY_DIR}/config.h)

set(QPP_SRC
    src/QC_SFTPClient.qpp
    src/QC_SftpPollOperation.qpp
    src/QC_SSH2Base.qpp
    src/QC_SSH2Channel.qpp
    src/QC_SSH2Client.qpp
    src/QC_SSH2Listener.qpp
)

set(CPP_SRC
    src/SftpExchange.cpp
    src/SFTPClient.cpp
    src/SftpPollOperation.cpp
    src/SSH2Channel.cpp
    src/SSH2Client.cpp
    src/SSH2Listener.cpp
    src/ssh2-module.cpp
)

qore_wrap_qpp_value(QPP_SOURCES DOXLIST _dox_src METALIST QPP_META_SRC ${QPP_SRC})

set(module_name "ssh2")

set(QORE_DOX_TMPL_SRC
  docs/mainpage.doxygen.tmpl
    docs/guide-best_practices.dox.tmpl
    docs/guide-codetags.dox.tmpl
    docs/guide-examples.dox.tmpl
    docs/guide-ssh2releasenotes.dox.tmpl
    docs/guide-thread_safety.dox.tmpl
)

if (DEFINED ENV{DOXYGEN_EXECUTABLE})
    set(DOXYGEN_EXECUTABLE $ENV{DOXYGEN_EXECUTABLE})
endif()

add_library(${module_name} MODULE ${CPP_SRC} ${QPP_SOURCES})
set(MODULE_DOX_INPUT ${CMAKE_BINARY_DIR}/mainpage.dox ${_dox_src})
list(APPEND MODULE_DOX_INPUT
    ${CMAKE_CURRENT_BINARY_DIR}/guide-best_practices.dox
    ${CMAKE_CURRENT_BINARY_DIR}/guide-codetags.dox
    ${CMAKE_CURRENT_BINARY_DIR}/guide-examples.dox
    ${CMAKE_CURRENT_BINARY_DIR}/guide-ssh2releasenotes.dox
    ${CMAKE_CURRENT_BINARY_DIR}/guide-thread_safety.dox
)
set(QORE_DOXYGEN_IMAGES "${CMAKE_CURRENT_SOURCE_DIR}/qlib/SftpClientDataProvider/sftp-logo.svg")
qore_external_binary_module(${module_name} ${PROJECT_VERSION} ${LIBSSH2_LDFLAGS} OpenSSL::Crypto)

qore_external_user_module("qlib/SftpClientDataProvider" "")
qore_external_user_module("qlib/SftpPollerUtil.qm" "")
qore_external_user_module("qlib/SftpPoller.qm" "SftpPollerUtil")
qore_external_user_module("qlib/Ssh2Connections.qm" "SftpPollerUtil")

# Reconcile the installed i18n catalog root against the fragments these modules
# currently own.  Installing catalogs is otherwise additive: a fragment installed by
# an earlier generation of these sources survives every later install, is still
# discovered, and makes catalog composition fail as soon as the current generation
# describes the same app differently.
#
# This must come after every call above that installs catalogs, both because those
# calls record the fragment set and because install() rules run in declaration order,
# which is what publishes the manifest after the fragments it describes.  Removals are
# scoped to this project, so fragments Qore and other products install into the same
# shared catalog root are untouched.  Guarded because the helper arrived in Qore 2.3.
if (COMMAND qore_finalize_catalog_install)
    qore_finalize_catalog_install()
endif()

qore_dist(${PROJECT_VERSION})

# install qpp metadata files
if (COMMAND qore_install_qpp_metadata)
    qore_install_qpp_metadata(${module_name} ${QPP_META_SRC})
else()
    install(FILES ${QPP_META_SRC}
            DESTINATION ${CMAKE_INSTALL_DATADIR}/qore/metadata)
endif()

qore_config_info()

if (DOXYGEN_FOUND)
    qore_wrap_dox(QORE_DOX_SRC ${QORE_DOX_TMPL_SRC})
    add_custom_target(QORE_MOD_DOX_FILES DEPENDS ${QORE_DOX_SRC})
    add_dependencies(docs-module QORE_MOD_DOX_FILES)
    if (QORE_SSH2_STRICT_DOCS)
        file(GLOB _ssh2_user_doxyfiles "${CMAKE_BINARY_DIR}/doxygen/Doxyfile.*")
        foreach(_ssh2_doxyfile IN LISTS _ssh2_user_doxyfiles)
            file(APPEND "${_ssh2_doxyfile}" "\nWARN_AS_ERROR = FAIL_ON_WARNINGS\n")
        endforeach()
        file(APPEND "${CMAKE_BINARY_DIR}/Doxyfile" "\nWARN_AS_ERROR = FAIL_ON_WARNINGS\n")
    endif()
endif()

# Resolve links between the native API and all companion user modules.
if (DOXYGEN_FOUND)
    qore_binary_module_two_phase_docs(${module_name} "SftpClientDataProvider;SftpPoller;SftpPollerUtil;Ssh2Connections")
endif()
