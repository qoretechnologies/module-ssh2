/*
    modules/ssh2/ssh2-module.cpp

    SSH2/SFTP integration to QORE

    Qore Programming Language

    Copyright (C) 2009 Wolfgang Ritzinger
    Copyright (C) 2010 - 2026 Qore Technologies, s.r.o.

    This library is free software; you can redistribute it and/or
    modify it under the terms of the GNU Lesser General Public
    License as published by the Free Software Foundation; either
    version 2.1 of the License, or (at your option) any later version.

    This library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
    Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public
    License along with this library; if not, write to the Free Software
    Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
*/

#include <qore/Qore.h>

#include "ssh2-module.h"
#include "QC_SSH2Base.h"
#include "SSH2Client.h"
#include "SFTPClient.h"
#include "SSH2Channel.h"
#include "SSH2Listener.h"
#include "SftpPollOperation.h"

#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <dlfcn.h>

// thread-local storage for password for faked keyboard-interactive authentication
TLKeyboardPassword keyboardPassword;

// process-global ssh2 host key default configuration
//
// precedence (highest to lowest): explicit per-object setter (SSH2Base instance methods) >
// process-global programmatic setter (SSH2Base::setDefault*()) > QORE_SSH2_DEFAULT_* environment
// variable > built-in default (verification on, persistent TOFU policy,
// per-OS-user ~/.ssh/known_hosts).
//
// the environment variables are parsed once as the baseline in ssh2_module_init(); programmatic
// setters called later override that baseline; per-object instance setters always win as they set
// instance state directly after construction.
namespace {
struct Ssh2HostKeyDefaults {
    bool verify = true;
    int policy = SSH2_HOSTKEY_TOFU;
    int kh_mode = SSH2_KH_DEFAULT_AUTO;
    std::string kh_path;
    // whether clients can log in with the name, key files and SSH agent of the user running the process
    bool process_login = true;
};
}
static QoreThreadLock ssh2_defaults_lock;
static Ssh2HostKeyDefaults ssh2_defaults;
//! the registration of the fork handler of ssh2_defaults_lock, whose holders only copy the defaults (a leaf lock)
static QoreForkHandlerRegistration* ssh2_defaults_fork_reg = nullptr;
QoreEnumDecl* enumSsh2HostKeyPolicy = nullptr;
QoreEnumDecl* enumSsh2ClientAuthOrder = nullptr;
QoreEnumDecl* enumSsh2ClientIdentityFallbackPolicy = nullptr;

static bool ssh2_parse_env_bool(const char* val, bool def) {
    if (!val || !val[0]) {
        return def;
    }
    if (!strcasecmp(val, "1") || !strcasecmp(val, "true") || !strcasecmp(val, "yes")
        || !strcasecmp(val, "on")) {
        return true;
    }
    if (!strcasecmp(val, "0") || !strcasecmp(val, "false") || !strcasecmp(val, "no")
        || !strcasecmp(val, "off")) {
        return false;
    }
    return def;
}

void ssh2_init_host_key_defaults() {
    // the variables are read under the process environment lock, as other threads can change the environment while
    // the module is loaded; each value is a copy that stays valid however the environment changes
    QoreEnvironmentValue verify_env("QORE_SSH2_DEFAULT_VERIFY_HOST_KEY");
    QoreEnvironmentValue policy_env("QORE_SSH2_DEFAULT_HOST_KEY_POLICY");
    QoreEnvironmentValue known_hosts_env("QORE_SSH2_DEFAULT_KNOWN_HOSTS");
    QoreEnvironmentValue process_login_env("QORE_SSH2_DEFAULT_PROCESS_LOGIN");

    AutoLocker al(ssh2_defaults_lock);

    if (const char* v = verify_env.c_str()) {
        ssh2_defaults.verify = ssh2_parse_env_bool(v, ssh2_defaults.verify);
    }

    if (const char* v = policy_env.c_str()) {
        if (!strcasecmp(v, "reject") || !strcasecmp(v, "0")) {
            ssh2_defaults.policy = SSH2_HOSTKEY_REJECT;
        } else if (!strcasecmp(v, "tofu") || !strcasecmp(v, "1")) {
            ssh2_defaults.policy = SSH2_HOSTKEY_TOFU;
        } else if (!strcasecmp(v, "tofu-session") || !strcasecmp(v, "tofu_session")
            || !strcasecmp(v, "session") || !strcasecmp(v, "2")) {
            ssh2_defaults.policy = SSH2_HOSTKEY_TOFU_SESSION;
        }
    }

    if (const char* v = process_login_env.c_str()) {
        ssh2_defaults.process_login = ssh2_parse_env_bool(v, ssh2_defaults.process_login);
    }

    // QORE_SSH2_DEFAULT_KNOWN_HOSTS: unset -> AUTO (built-in per-user); set but empty -> DISABLED
    // (no implicit known_hosts file); set to a path -> EXPLICIT (use that path)
    if (const char* v = known_hosts_env.c_str()) {
        if (v[0]) {
            ssh2_defaults.kh_mode = SSH2_KH_DEFAULT_EXPLICIT;
            ssh2_defaults.kh_path = v;
        } else {
            ssh2_defaults.kh_mode = SSH2_KH_DEFAULT_DISABLED;
            ssh2_defaults.kh_path.clear();
        }
    }
}

bool ssh2_get_default_verify_host_key() {
    AutoLocker al(ssh2_defaults_lock);
    return ssh2_defaults.verify;
}

//! returns true if the caller is sandboxed, with the error that a change it is refused raises in \a refused
/** The defaults are process-wide: every client created afterwards by the code of any Program takes them, so sandboxed
    code, or code acting for it, cannot make them less strict (qore#6846).  The caller is checked before the lock of the
    defaults is taken, which is a leaf lock.
*/
static bool ssh2_caller_is_sandboxed(const char* what, ExceptionSink& refused) {
#ifdef QORE_HAVE_CHECK_PROCESS_WIDE_REGISTRATION
    return qore_check_process_wide_registration(what, &refused) != 0;
#else
    // a Qore library without the check: the sandbox that governs the caller's policy decides, which honors a policy
    // barrier of trusted code
    QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
    if (!smh) {
        return false;
    }
    refused.raiseException("SANDBOX-REGISTRATION-ERROR", "code that is sandboxed or acts for sandboxed code cannot "
        "%s: a process-wide registry or setting is shared by the code of every Program in the process", what);
    return true;
#endif
}

//! returns the strictness of a host key policy: the higher, the fewer host keys are accepted
static int ssh2_host_key_policy_rank(int policy) {
    switch (policy) {
        // no unknown key is accepted
        case SSH2_HOSTKEY_REJECT: return 2;
        // an unknown key is accepted once and recorded, so that a later change is refused
        case SSH2_HOSTKEY_TOFU: return 1;
        // an unknown key is accepted for the session only, so every session accepts a new key
        default: return 0;
    }
}

int ssh2_set_default_verify_host_key(bool verify, ExceptionSink* xsink) {
    ExceptionSink refused;
    bool sandboxed = ssh2_caller_is_sandboxed("disable the process-wide default host key verification of SSH2 "
        "clients", refused);
    {
        AutoLocker al(ssh2_defaults_lock);
        // sandboxed code can make the default stricter, never weaker (qore#6846)
        if (!sandboxed || verify || !ssh2_defaults.verify) {
            ssh2_defaults.verify = verify;
            refused.clear();
            return 0;
        }
    }
    xsink->assimilate(refused);
    return -1;
}

int ssh2_get_default_host_key_policy() {
    AutoLocker al(ssh2_defaults_lock);
    return ssh2_defaults.policy;
}

int ssh2_set_default_host_key_policy(int policy, ExceptionSink* xsink) {
    if (policy != SSH2_HOSTKEY_REJECT && policy != SSH2_HOSTKEY_TOFU
        && policy != SSH2_HOSTKEY_TOFU_SESSION) {
        xsink->raiseException("SSH2-HOSTKEY-POLICY-ERROR",
            "invalid host key policy %d; expected SSH2_HOSTKEY_REJECT (%d), SSH2_HOSTKEY_TOFU "
            "(%d), or SSH2_HOSTKEY_TOFU_SESSION (%d)", policy, SSH2_HOSTKEY_REJECT, SSH2_HOSTKEY_TOFU,
            SSH2_HOSTKEY_TOFU_SESSION);
        return -1;
    }
    ExceptionSink refused;
    bool sandboxed = ssh2_caller_is_sandboxed("make the process-wide default host key policy of SSH2 clients less "
        "strict", refused);
    {
        AutoLocker al(ssh2_defaults_lock);
        // sandboxed code can make the default stricter, never weaker (qore#6846)
        if (!sandboxed || ssh2_host_key_policy_rank(policy) >= ssh2_host_key_policy_rank(ssh2_defaults.policy)) {
            ssh2_defaults.policy = policy;
            refused.clear();
            return 0;
        }
    }
    xsink->assimilate(refused);
    return -1;
}

int ssh2_get_default_known_hosts(std::string& path) {
    AutoLocker al(ssh2_defaults_lock);
    if (ssh2_defaults.kh_mode == SSH2_KH_DEFAULT_EXPLICIT) {
        path = ssh2_defaults.kh_path;
    }
    return ssh2_defaults.kh_mode;
}

int ssh2_set_default_known_hosts(int mode, const char* path, ExceptionSink* xsink) {
    // the default known_hosts file decides which host keys every later client of every Program accepts: another
    // file can hold keys that the caller chose, so sandboxed code cannot change it (qore#6846)
    ExceptionSink refused;
    if (ssh2_caller_is_sandboxed("change the process-wide default known_hosts file of SSH2 clients", refused)) {
        xsink->assimilate(refused);
        return -1;
    }
    AutoLocker al(ssh2_defaults_lock);
    ssh2_defaults.kh_mode = mode;
    if (mode == SSH2_KH_DEFAULT_EXPLICIT && path) {
        ssh2_defaults.kh_path = path;
    } else {
        ssh2_defaults.kh_path.clear();
    }
    return 0;
}

bool ssh2_get_default_process_login() {
    AutoLocker al(ssh2_defaults_lock);
    return ssh2_defaults.process_login;
}

int ssh2_set_default_process_login(bool enable, ExceptionSink* xsink) {
    // it decides how the clients of every Program log in, so sandboxed code can change it in neither direction
    ExceptionSink refused;
    if (ssh2_caller_is_sandboxed("change whether SSH2 clients can log in as the user running the process by default",
            refused)) {
        xsink->assimilate(refused);
        return -1;
    }
    AutoLocker al(ssh2_defaults_lock);
    ssh2_defaults.process_login = enable;
    return 0;
}

bool ssh2_caller_may_use_process_login() {
    // the sandbox that governs the caller's policy decides, as for the files and sockets of a client: parse options
    // without a sandbox do not refuse it, and trusted code can act as the system in a policy barrier
    QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
    return !smh;
}

static QoreNamespace ssh2ns("Qore::SSH2"); // namespace

// for verifying the minimum required version of the library
static const char *qore_libssh2_version = 0;

static void ssh2_module_init(QoreModuleInitContext& ctx, ExceptionSink& xsink);
static void ssh2_module_ns_init(QoreNamespace* rns, QoreNamespace* qns, ExceptionSink& xsink);
static void ssh2_module_delete();

extern "C" DLLEXPORT void ssh2_qore_module_desc(QoreModuleInfo& mod_info) {
    mod_info.name = "ssh2";
    mod_info.version = PACKAGE_VERSION;
    mod_info.desc = "SSH2/SFTP client module";
    mod_info.author = "Wolfgang Ritzinger";
    mod_info.url = "http://qore.org";
    mod_info.api_major = QORE_MODULE_API_MAJOR;
    mod_info.api_minor = QORE_MODULE_API_MINOR;
    mod_info.init = ssh2_module_init;
    mod_info.ns_init = ssh2_module_ns_init;
    mod_info.del = ssh2_module_delete;
#ifdef QORE_HAS_MODULE_NS_PURGE
    // the namespace is purged when the module is deleted, before the types are freed (see QoreModuleInfo::ns)
    mod_info.ns = &ssh2ns;
#endif
    mod_info.license = QL_MIT;
    mod_info.license_str = "MIT";
    mod_info.dependencies.push_back("sshutil");
}

emap_t ssh2_emap;
edmap_t sftp_emap;

DLLLOCAL const TypedHashDecl* hashdeclSftpExchangeSpec;
DLLLOCAL const TypedHashDecl* hashdeclSftpExchangeReceipt;
DLLLOCAL const TypedHashDecl* hashdeclSftpFileInfo;
DLLLOCAL const TypedHashDecl* hashdeclSftpDirInfo;
DLLLOCAL const TypedHashDecl* hashdeclSftpConnectionInfo;
DLLLOCAL const TypedHashDecl* hashdeclSsh2ConnectionInfo;
DLLLOCAL const TypedHashDecl* hashdeclSsh2StatInfo;
DLLLOCAL const TypedHashDecl* hashdeclSftpStatVfsInfo;
DLLLOCAL const TypedHashDecl* hashdeclSsh2ExitSignalInfo;
DLLLOCAL const TypedHashDecl* hashdeclSsh2HostKeyInfo;
DLLLOCAL const TypedHashDecl* hashdeclSsh2HostKeyFingerprintInfo;
DLLLOCAL const TypedHashDecl* hashdeclSsh2HostKeyMismatchInfo;
// module-internal cache of the sshutil abstract provider classes; populated
// in ssh2_module_init() by dlsym() on sshutil's public accessor functions
// after the declared sshutil dependency has been loaded
DLLLOCAL QoreClass* QC_ABSTRACTSSHCLIENTIDENTITYPROVIDER = nullptr;
DLLLOCAL QoreClass* QC_ABSTRACTSSHHOSTKEYSTORE = nullptr;

using sshutil_get_class_t = QoreClass* (*)();

static int ssh2_resolve_sshutil_class(QoreClass*& target, const char* accessor, const char* class_name,
        ExceptionSink& xsink) {
    dlerror();
    void* ptr = dlsym(RTLD_DEFAULT, accessor);
    const char* err = dlerror();
    if (err) {
        xsink.raiseException("MODULE-INIT-ERROR", "could not resolve required sshutil accessor '%s': %s",
            accessor, err);
        return -1;
    }

    sshutil_get_class_t get_class = reinterpret_cast<sshutil_get_class_t>(ptr);
    target = get_class();
    if (!target) {
        xsink.raiseException("MODULE-INIT-ERROR",
            "required sshutil accessor '%s' returned no %s class pointer", accessor, class_name);
        return -1;
    }
    return 0;
}

static void ssh2_module_init(QoreModuleInitContext& ctx, ExceptionSink& xsink) {
    if (ssh2_resolve_sshutil_class(QC_ABSTRACTSSHCLIENTIDENTITYPROVIDER,
            "sshutil_get_abstract_ssh_client_identity_provider_class", "AbstractSshClientIdentityProvider",
            xsink)
            || ssh2_resolve_sshutil_class(QC_ABSTRACTSSHHOSTKEYSTORE,
                "sshutil_get_abstract_ssh_host_key_store_class", "AbstractSshHostKeyStore", xsink)) {
        return;
    }

    qore_libssh2_version = libssh2_version(LIBSSH2_VERSION_NUM);
    if (!qore_libssh2_version) {
        xsink.raiseException("MODULE-INIT-ERROR", "the runtime version of the library is too old; got '%s', expecting minimum version '%s'", libssh2_version(0), LIBSSH2_VERSION);
        return;
    }

    // parse the QORE_SSH2_DEFAULT_* environment variables into the process-global host key
    // defaults; this is the baseline that programmatic SSH2Base::setDefault*() calls override
    ssh2_init_host_key_defaults();

    // a child process created with fork() while another thread held the lock would wait for it forever
    assert(!ssh2_defaults_fork_reg);
    ssh2_defaults_fork_reg = qore_register_fork_handler(QFR_MODULE_LEAF, "ssh2_defaults",
        qore_fork_prepare_thread_lock, qore_fork_parent_thread_lock, qore_fork_child_thread_lock,
        &ssh2_defaults_lock);
    if (!ssh2_defaults_fork_reg) {
        xsink.outOfMemory();
        return;
    }

    // setup ssh2 error map
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_SOCKET_NONE, "LIBSSH2_ERROR_SOCKET_NONE"));
#ifdef LIBSSH2_ERROR_BANNER_RECV
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_BANNER_RECV, "LIBSSH2_ERROR_BANNER_RECV"));
#endif
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_BANNER_SEND, "LIBSSH2_ERROR_BANNER_SEND"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_INVALID_MAC, "LIBSSH2_ERROR_INVALID_MAC"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_KEX_FAILURE, "LIBSSH2_ERROR_KEX_FAILURE"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_ALLOC, "LIBSSH2_ERROR_ALLOC"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_SOCKET_SEND, "LIBSSH2_ERROR_SOCKET_SEND"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_KEY_EXCHANGE_FAILURE, "LIBSSH2_ERROR_KEY_EXCHANGE_FAILURE"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_TIMEOUT, "LIBSSH2_ERROR_TIMEOUT"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_HOSTKEY_INIT, "LIBSSH2_ERROR_HOSTKEY_INIT"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_HOSTKEY_SIGN, "LIBSSH2_ERROR_HOSTKEY_SIGN"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_DECRYPT, "LIBSSH2_ERROR_DECRYPT"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_SOCKET_DISCONNECT, "LIBSSH2_ERROR_SOCKET_DISCONNECT"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_PROTO, "LIBSSH2_ERROR_PROTO"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_PASSWORD_EXPIRED, "LIBSSH2_ERROR_PASSWORD_EXPIRED"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_FILE, "LIBSSH2_ERROR_FILE"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_METHOD_NONE, "LIBSSH2_ERROR_METHOD_NONE"));
#ifdef LIBSSH2_ERROR_AUTHENTICATION_FAILED
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_AUTHENTICATION_FAILED, "LIBSSH2_ERROR_AUTHENTICATION_FAILED"));
#endif
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_PUBLICKEY_UNRECOGNIZED, "LIBSSH2_ERROR_PUBLICKEY_UNRECOGNIZED"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_PUBLICKEY_UNVERIFIED, "LIBSSH2_ERROR_PUBLICKEY_UNVERIFIED"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_CHANNEL_OUTOFORDER, "LIBSSH2_ERROR_CHANNEL_OUTOFORDER"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_CHANNEL_FAILURE, "LIBSSH2_ERROR_CHANNEL_FAILURE"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_CHANNEL_REQUEST_DENIED, "LIBSSH2_ERROR_CHANNEL_REQUEST_DENIED"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_CHANNEL_UNKNOWN, "LIBSSH2_ERROR_CHANNEL_UNKNOWN"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_CHANNEL_WINDOW_EXCEEDED, "LIBSSH2_ERROR_CHANNEL_WINDOW_EXCEEDED"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_CHANNEL_PACKET_EXCEEDED, "LIBSSH2_ERROR_CHANNEL_PACKET_EXCEEDED"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_CHANNEL_CLOSED, "LIBSSH2_ERROR_CHANNEL_CLOSED"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_CHANNEL_EOF_SENT, "LIBSSH2_ERROR_CHANNEL_EOF_SENT"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_SCP_PROTOCOL, "LIBSSH2_ERROR_SCP_PROTOCOL"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_ZLIB, "LIBSSH2_ERROR_ZLIB"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_SOCKET_TIMEOUT, "LIBSSH2_ERROR_SOCKET_TIMEOUT"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_SFTP_PROTOCOL, "LIBSSH2_ERROR_SFTP_PROTOCOL"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_REQUEST_DENIED, "LIBSSH2_ERROR_REQUEST_DENIED"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_METHOD_NOT_SUPPORTED, "LIBSSH2_ERROR_METHOD_NOT_SUPPORTED"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_INVAL, "LIBSSH2_ERROR_INVAL"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_INVALID_POLL_TYPE, "LIBSSH2_ERROR_INVALID_POLL_TYPE"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_PUBLICKEY_PROTOCOL, "LIBSSH2_ERROR_PUBLICKEY_PROTOCOL"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_EAGAIN, "LIBSSH2_ERROR_EAGAIN"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_BUFFER_TOO_SMALL, "LIBSSH2_ERROR_BUFFER_TOO_SMALL"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_BAD_USE, "LIBSSH2_ERROR_BAD_USE"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_COMPRESS, "LIBSSH2_ERROR_COMPRESS"));
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_OUT_OF_BOUNDARY, "LIBSSH2_ERROR_OUT_OF_BOUNDARY"));
#ifdef LIBSSH2_ERROR_AGENT_PROTOCOL
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_AGENT_PROTOCOL, "LIBSSH2_ERROR_AGENT_PROTOCOL"));
#endif
#ifdef LIBSSH2_ERROR_SOCKET_RECV
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_SOCKET_RECV, "LIBSSH2_ERROR_SOCKET_RECV"));
#endif
#ifdef LIBSSH2_ERROR_ENCRYPT
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_ENCRYPT, "LIBSSH2_ERROR_ENCRYPT"));
#endif
#ifdef LIBSSH2_ERROR_BAD_SOCKET
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_BAD_SOCKET, "LIBSSH2_ERROR_BAD_SOCKET"));
#endif
#ifdef LIBSSH2_ERROR_KNOWN_HOSTS
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_KNOWN_HOSTS, "LIBSSH2_ERROR_KNOWN_HOSTS"));
#endif
    ssh2_emap.insert(emap_t::value_type(LIBSSH2_ERROR_BANNER_NONE, "LIBSSH2_ERROR_BANNER_NONE"));

    // setup sftp error map
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_OK, ErrDesc("LIBSSH2_FX_OK", "success")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_EOF, ErrDesc("LIBSSH2_FX_EOF", "EOF: end of file")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_NO_SUCH_FILE, ErrDesc("LIBSSH2_FX_NO_SUCH_FILE", "file does not exist")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_PERMISSION_DENIED, ErrDesc("LIBSSH2_FX_PERMISSION_DENIED", "permission denied")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_FAILURE, ErrDesc("LIBSSH2_FX_FAILURE", "command failed")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_BAD_MESSAGE, ErrDesc("LIBSSH2_FX_BAD_MESSAGE", "bad message")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_NO_CONNECTION, ErrDesc("LIBSSH2_FX_NO_CONNECTION", "no connection")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_CONNECTION_LOST, ErrDesc("LIBSSH2_FX_CONNECTION_LOST", "connection lost")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_OP_UNSUPPORTED, ErrDesc("LIBSSH2_FX_OP_UNSUPPORTED", "sshd sftp server does not support this operation")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_INVALID_HANDLE, ErrDesc("LIBSSH2_FX_INVALID_HANDLE", "invalid handle")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_NO_SUCH_PATH, ErrDesc("LIBSSH2_FX_NO_SUCH_PATH", "path does not exist")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_FILE_ALREADY_EXISTS, ErrDesc("LIBSSH2_FX_FILE_ALREADY_EXISTS", "file already exists")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_WRITE_PROTECT, ErrDesc("LIBSSH2_FX_WRITE_PROTECT", "write protected")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_NO_MEDIA, ErrDesc("LIBSSH2_FX_NO_MEDIA", "no media")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_NO_SPACE_ON_FILESYSTEM, ErrDesc("LIBSSH2_FX_NO_SPACE_ON_FILESYSTEM", "filesystem full")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_QUOTA_EXCEEDED, ErrDesc("LIBSSH2_FX_QUOTA_EXCEEDED", "quota exceeded")));
#ifdef LIBSSH2_FX_UNKNOWN_PRINCIPAL
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_UNKNOWN_PRINCIPAL, ErrDesc("LIBSSH2_FX_UNKNOWN_PRINCIPAL", "unknown principal")));
#else
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_UNKNOWN_PRINCIPLE, ErrDesc("LIBSSH2_FX_UNKNOWN_PRINCIPAL", "unknown principal")));
#endif
#ifdef LIBSSH2_FX_LOCK_CONFLICT
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_LOCK_CONFLICT, ErrDesc("LIBSSH2_FX_LOCK_CONFLICT", "lock conflict")));
#else
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_LOCK_CONFlICT, ErrDesc("LIBSSH2_FX_LOCK_CONFLICT", "lock conflict")));
#endif
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_DIR_NOT_EMPTY, ErrDesc("LIBSSH2_FX_DIR_NOT_EMPTY", "directory not empty")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_NOT_A_DIRECTORY, ErrDesc("LIBSSH2_FX_NOT_A_DIRECTORY", "not a directory")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_INVALID_FILENAME, ErrDesc("LIBSSH2_FX_INVALID_FILENAME", "invalid filename")));
    sftp_emap.insert(edmap_t::value_type(LIBSSH2_FX_LINK_LOOP, ErrDesc("LIBSSH2_FX_LINK_LOOP", "link loop")));

    // add all hashdecls first
    hashdeclSftpExchangeSpec = init_hashdecl_SftpExchangeSpec(ssh2ns);
    hashdeclSftpExchangeReceipt = init_hashdecl_SftpExchangeReceipt(ssh2ns);
    hashdeclSftpFileInfo = init_hashdecl_SftpFileInfo(ssh2ns);
    hashdeclSftpDirInfo = init_hashdecl_SftpDirInfo(ssh2ns);
    hashdeclSftpConnectionInfo = init_hashdecl_SftpConnectionInfo(ssh2ns);
    hashdeclSsh2ConnectionInfo = init_hashdecl_Ssh2ConnectionInfo(ssh2ns);
    hashdeclSsh2StatInfo = init_hashdecl_Ssh2StatInfo(ssh2ns);
    hashdeclSftpStatVfsInfo = init_hashdecl_SftpStatVfsInfo(ssh2ns);
    hashdeclSsh2ExitSignalInfo = init_hashdecl_Ssh2ExitSignalInfo(ssh2ns);
    hashdeclSsh2HostKeyInfo = init_hashdecl_Ssh2HostKeyInfo(ssh2ns);
    hashdeclSsh2HostKeyFingerprintInfo = init_hashdecl_Ssh2HostKeyFingerprintInfo(ssh2ns);
    hashdeclSsh2HostKeyMismatchInfo = init_hashdecl_Ssh2HostKeyMismatchInfo(ssh2ns);

    // all classes belonging to here
    enumSsh2HostKeyPolicy = init_enum_Ssh2HostKeyPolicy(ssh2ns);
    enumSsh2ClientAuthOrder = init_enum_Ssh2ClientAuthOrder(ssh2ns);
    enumSsh2ClientIdentityFallbackPolicy = init_enum_Ssh2ClientIdentityFallbackPolicy(ssh2ns);

    // NOTE: SSH2Listener must be initialized before SSH2Client because SSH2Client
    // references SSH2Listener as a return type for forwardListen()
    ssh2ns.addSystemClass(initSSH2BaseClass(ssh2ns));
    ssh2ns.addSystemClass(initSSH2ChannelClass(ssh2ns));
#ifdef HAVE_LIBSSH2_FORWARD_LISTEN
    ssh2ns.addSystemClass(initSSH2ListenerClass(ssh2ns));
#endif
    ssh2ns.addSystemClass(initSSH2ClientClass(ssh2ns));
    // NOTE: SftpPollOperation must be initialized before SFTPClient because SFTPClient
    // references SftpPollOperation as the return type for startPollGetFile()
    ssh2ns.addSystemClass(initSftpPollOperationClass(ssh2ns));
    ssh2ns.addSystemClass(initSFTPClientClass(ssh2ns));

    // constants
    ssh2ns.addConstant("Version", new QoreStringNode(qore_libssh2_version));

    // host key policy constants
    ssh2ns.addConstant("SSH2_HOSTKEY_REJECT", SSH2_HOSTKEY_REJECT);
    ssh2ns.addConstant("SSH2_HOSTKEY_TOFU", SSH2_HOSTKEY_TOFU);
    ssh2ns.addConstant("SSH2_HOSTKEY_TOFU_SESSION", SSH2_HOSTKEY_TOFU_SESSION);
    ssh2ns.addConstant("SSH2_CLIENT_AUTH_EXPLICIT_FIRST", SSH2_CLIENT_AUTH_EXPLICIT_FIRST);
    ssh2ns.addConstant("SSH2_CLIENT_AUTH_PROVIDER_FIRST", SSH2_CLIENT_AUTH_PROVIDER_FIRST);
    ssh2ns.addConstant("SSH2_CLIENT_ID_FALLBACK_DISABLED", SSH2_CLIENT_ID_FALLBACK_DISABLED);
    ssh2ns.addConstant("SSH2_CLIENT_ID_FALLBACK_AGENT", SSH2_CLIENT_ID_FALLBACK_AGENT);
    ssh2ns.addConstant("SSH2_CLIENT_ID_FALLBACK_DEFAULT_KEYS", SSH2_CLIENT_ID_FALLBACK_DEFAULT_KEYS);
    ssh2ns.addConstant("SSH2_CLIENT_ID_FALLBACK_AGENT_AND_DEFAULT_KEYS",
        SSH2_CLIENT_ID_FALLBACK_AGENT_AND_DEFAULT_KEYS);

#ifdef HAVE_LIBSSH2_TRACE
    // trace bitmask constants
    ssh2ns.addConstant("SSH2_TRACE_TRANS", (int64)LIBSSH2_TRACE_TRANS);
    ssh2ns.addConstant("SSH2_TRACE_KEX", (int64)LIBSSH2_TRACE_KEX);
    ssh2ns.addConstant("SSH2_TRACE_AUTH", (int64)LIBSSH2_TRACE_AUTH);
    ssh2ns.addConstant("SSH2_TRACE_CONN", (int64)LIBSSH2_TRACE_CONN);
    ssh2ns.addConstant("SSH2_TRACE_SCP", (int64)LIBSSH2_TRACE_SCP);
    ssh2ns.addConstant("SSH2_TRACE_SFTP", (int64)LIBSSH2_TRACE_SFTP);
    ssh2ns.addConstant("SSH2_TRACE_ERROR", (int64)LIBSSH2_TRACE_ERROR);
    ssh2ns.addConstant("SSH2_TRACE_PUBLICKEY", (int64)LIBSSH2_TRACE_PUBLICKEY);
    ssh2ns.addConstant("SSH2_TRACE_SOCKET", (int64)LIBSSH2_TRACE_SOCKET);
#endif

}

static void ssh2_module_ns_init(QoreNamespace* rns, QoreNamespace* qns, ExceptionSink& xsink) {
   QORE_TRACE("ssh2_module_ns_init()");

#ifdef LIBSSH2_INIT_NO_CRYPTO
   libssh2_init(LIBSSH2_INIT_NO_CRYPTO);
#endif

   qns->addInitialNamespace(ssh2ns.copy());
}

static void ssh2_module_delete() {
   QORE_TRACE("ssh2_module_delete()");
   qore_unregister_fork_handler(ssh2_defaults_fork_reg);
   ssh2_defaults_fork_reg = nullptr;
}
