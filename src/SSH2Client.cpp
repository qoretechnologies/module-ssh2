/* -*- indent-tabs-mode: nil -*- */
/*
    SSH2Client.cpp

    libssh2 ssh2 client integration into qore

    Copyright 2009 Wolfgang Ritzinger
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

#include "SSH2Client.h"
#include "SSH2Channel.h"
#include "SSH2Listener.h"

#include <algorithm>
#include <memory>
#include <string>
#include <map>
#include <utility>
#include <cstring>
#include <chrono>
#include <vector>
#include <sys/types.h>
#ifdef HAVE_PWD_H
#include <pwd.h>
#endif
#include <errno.h>
#include <strings.h>
#include <sys/stat.h>

#include <openssl/crypto.h>

#include <assert.h>
#include <unistd.h>
#ifndef _Q_WINDOWS
#include <netdb.h>
#include <sys/socket.h>
#include <sys/un.h>
#else
#include <ws2tcpip.h>
#endif

static const char *SSH2CLIENT_TIMEOUT = "SSH2CLIENT-TIMEOUT";
static const char *SSH2CLIENT_NOT_CONNECTED = "SSH2CLIENT-NOT-CONNECTED";
static const char *SSH2CLIENT_CONNECT_ERROR = "SSH2CLIENT-CONNECT-ERROR";
const char *SSH2_ERROR = "SSH2-ERROR";
const char *SSH2_CONNECTED = "SSH2-CONNECTED";

#ifdef HAVE_PWD_H
//! the name and the home directory of the user that runs the process
struct Ssh2ProcessUser {
    std::string name;
    std::string home;
};

//! Looks up the user that runs the process; returns false if there is no entry for it
/** Clients are created in any thread, so the entry is read with getpwuid_r() into a buffer of this call: the data that
    getpwuid() returns is shared by all threads.
*/
static bool ssh2_get_process_user(Ssh2ProcessUser& user) {
    // the largest entry that is read
    constexpr size_t max_size = 1024 * 1024;
    std::vector<char> buf(1024);
    struct passwd entry;
    struct passwd* found = nullptr;
    int rc;
    while ((rc = getpwuid_r(getuid(), &entry, buf.data(), buf.size(), &found)) == EINTR
            || (rc == ERANGE && buf.size() < max_size)) {
        if (rc == ERANGE) {
            buf.resize(buf.size() * 2);
        }
    }
    if (rc || !found || !found->pw_name) {
        return false;
    }
    user.name = found->pw_name;
    user.home = found->pw_dir ? found->pw_dir : "";
    return true;
}
#endif

std::string mode2str(const int mode) {
    std::string ret=std::string("----------");
    int tmode=mode;
    for(int i=2; i>=0; i--) {
        if (tmode & 001) {
            ret[1+2+i*3]='x';
        }
        if (tmode & 002) {
            ret[1+1+i*3]='w';
        }
        if (tmode & 004) {
            ret[1+0+i*3]='r';
        }
        tmode>>=3;
    }
#ifdef S_ISDIR
    if (S_ISDIR(mode)) {
        ret[0]='d';
    }
#endif
#ifdef S_ISBLK
    if (S_ISBLK(mode)) {
        ret[0]='b';
    }
#endif
#ifdef S_ISCHR
    if (S_ISCHR(mode)) {
        ret[0]='c';
    }
#endif
#ifdef S_ISFIFO
    if (S_ISFIFO(mode)) {
        ret[0]='p';
    }
#endif
#ifdef S_ISLNK
    if (S_ISLNK(mode)) {
        ret[0]='l';
    }
#endif
#ifdef S_ISSOCK
    if (S_ISSOCK(mode)) {
        ret[0]='s';
    }
#endif

    return ret;
}

static void map_ssh2_sbuf_to_hash(QoreHashNode *h, struct stat *sbuf, ExceptionSink* xsink) {
    // note that dev_t on Linux is an unsigned 64-bit integer, so we could lose precision here
    h->setKeyValue("mode",        sbuf->st_mode, xsink);
    h->setKeyValue("permissions", new QoreStringNode(mode2str(sbuf->st_mode)), xsink);
    h->setKeyValue("size",        (int64)sbuf->st_size, xsink);

    h->setKeyValue("uid",         (int64)sbuf->st_uid, xsink);
    h->setKeyValue("gid",         (int64)sbuf->st_gid, xsink);

    h->setKeyValue("atime",       DateTimeNode::makeAbsolute(currentTZ(), (int64)sbuf->st_atime), xsink);
    h->setKeyValue("mtime",       DateTimeNode::makeAbsolute(currentTZ(), (int64)sbuf->st_mtime), xsink);
}

static int ssh2_check_fs_access(const char* path, int mode, const char* operation, ExceptionSink* xsink) {
    if (!path || !*path) {
        return 0;
    }
    if (getProgram() && (getProgram()->getParseOptions() & PO_NO_FILESYSTEM)) {
        if (xsink) {
            xsink->raiseException("ILLEGAL-FILESYSTEM-ACCESS",
                "%s for '%s' is not allowed when PO_NO_FILESYSTEM is set", operation, path);
        }
        return -1;
    }
    // a policy check: a policy barrier established by trusted code is honored (see
    // SandboxManager::callWithSystemPolicy())
    QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
    if (smh) {
        ExceptionSink local_xsink;
        ExceptionSink* check_xsink = xsink ? xsink : &local_xsink;
        if (!smh->checkFilesystemAccess(path, mode, check_xsink)) {
            if (!xsink && local_xsink) {
                local_xsink.clear();
            }
            return -1;
        }
    }
    return 0;
}

static bool ssh2_fs_access_allowed_quiet(const char* path, int mode, const char* operation) {
    ExceptionSink xsink;
    int rc = ssh2_check_fs_access(path, mode, operation, &xsink);
    if (xsink) {
        xsink.clear();
    }
    return !rc;
}

#ifndef _Q_WINDOWS
//! checks that the caller's sandbox allows a connection to the given UNIX socket path
/** @param path the socket path
    @param check_fs if true, the path is also checked as a local file

    @return 0 if allowed, -1 if denied or if the path cannot be checked (an exception is raised)
*/
static int ssh2_check_unix_socket_access(const char* path, bool check_fs, ExceptionSink* xsink) {
    QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
    if (!smh) {
        return 0;
    }
    struct sockaddr_un addr = {};
    if (strlen(path) >= sizeof(addr.sun_path)) {
        xsink->raiseException("NETWORK-ACCESS-DENIED", "cannot check UNIX socket path '%s' against the sandbox: "
            "the path is longer than %d bytes", path, static_cast<int>(sizeof(addr.sun_path) - 1));
        return -1;
    }
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    if (!smh->checkNetworkAccess(path, reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr), QSEC_NET_UNIX,
            xsink)) {
        return -1;
    }
    if (check_fs && !smh->checkFilesystemAccess(path, QSEC_READ | QSEC_WRITE, xsink)) {
        return -1;
    }
    return 0;
}
#endif

//! checks that the caller's sandbox allows a connection to the destination of a TCP tunnel
/** The SSH server makes the connection, so it can reach destinations that the caller could not connect to; as with
    a connection through a proxy, the sandbox must allow the destination as well as the server.  Every address that
    the host name resolves to must be allowed, and the server gets these addresses.

    @param addrs returns the checked addresses in the order of the lookup; empty if there is no sandbox

    @return 0 if allowed, -1 if denied or if the destination cannot be checked (an exception is raised)
*/
static int ssh2_check_tunnel_destination(const char* host, int port, std::vector<std::string>& addrs,
        ExceptionSink* xsink) {
    QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
    if (!smh) {
        return 0;
    }
    QoreStringMaker service("%d", port);
    QoreAddrInfo ai;
    if (ai.getInfo(xsink, host, service.c_str(), Q_AF_UNSPEC, 0, Q_SOCK_STREAM)) {
        return -1;
    }
    struct addrinfo* list = ai.getAddrInfo();
    if (!list) {
        xsink->raiseException("NETWORK-ACCESS-DENIED", "cannot check the destination '%s' of the SSH tunnel against "
            "the sandbox: the host name has no addresses", host);
        return -1;
    }
    for (struct addrinfo* p = list; p; p = p->ai_next) {
        if (!smh->checkNetworkAccess(host, p->ai_addr, p->ai_addrlen, QSEC_NET_TCP, xsink)) {
            return -1;
        }
        char addr[NI_MAXHOST];
        int rc = getnameinfo(p->ai_addr, p->ai_addrlen, addr, sizeof(addr), nullptr, 0, NI_NUMERICHOST);
        if (rc) {
            xsink->raiseException("NETWORK-ACCESS-DENIED", "cannot check the destination '%s' of the SSH tunnel "
                "against the sandbox: %s", host, gai_strerror(rc));
            return -1;
        }
        if (std::find(addrs.begin(), addrs.end(), addr) == addrs.end()) {
            addrs.push_back(addr);
        }
    }
    return 0;
}

// ensure the parent directory of the given file path exists, creating it with mode 0700 if it
// does not. This is needed for the auto-resolved ~/.ssh/known_hosts file under the TOFU policy:
// on a fresh account ~/.ssh may not exist yet, and without it libssh2_knownhost_writefile()
// fails and the accepted host key is never persisted, leaving every subsequent connection a
// first-use (and therefore man-in-the-middle) opportunity. Returns 0 if the parent directory
// exists or was created, -1 with errno set otherwise.
static int ensure_parent_dir(const char* path, ExceptionSink* xsink) {
    const char* slash = strrchr(path, '/');
    if (!slash || slash == path) {
        // no parent component (a bare relative name, or the filesystem root itself): nothing to
        // create - leave any failure to be reported by the subsequent write
        return 0;
    }
    std::string dir(path, slash - path);
    if (ssh2_check_fs_access(dir.c_str(), QSEC_CREATE, "creating known_hosts parent directory", xsink)) {
        return -1;
    }
    struct stat sb;
    if (!stat(dir.c_str(), &sb)) {
        if (S_ISDIR(sb.st_mode)) {
            return 0;
        }
        errno = ENOTDIR;
        return -1;
    }
    if (errno != ENOENT) {
        // the parent itself is inaccessible (EACCES, ENOTDIR on a path component, ...)
        return -1;
    }
    // 0700: the known_hosts directory (typically ~/.ssh) must not be group- or world-accessible
    if (mkdir(dir.c_str(), 0700) && errno != EEXIST) {
        return -1;
    }
    return 0;
}

static int64 ssh2_get_monotonic_nanos() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

static std::string ssh2_normalize_host(const std::string& host) {
    std::string rv(host);
    if (!rv.empty() && rv[rv.size() - 1] == '.') {
        rv.resize(rv.size() - 1);
    }
    for (char& c : rv) {
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        }
    }
    return rv;
}

static const char* ssh2_host_key_policy_name(int policy) {
    switch (policy) {
        case SSH2_HOSTKEY_REJECT:
            return "reject";
        case SSH2_HOSTKEY_TOFU:
            return "tofu";
        case SSH2_HOSTKEY_TOFU_SESSION:
            return "tofu-session";
    }
    return "unknown";
}

static const char* ssh2_client_auth_order_name(int order) {
    switch (order) {
        case SSH2_CLIENT_AUTH_EXPLICIT_FIRST:
            return "explicit-first";
        case SSH2_CLIENT_AUTH_PROVIDER_FIRST:
            return "provider-first";
    }
    return "unknown";
}

static const char* ssh2_client_identity_fallback_policy_name(int policy) {
    switch (policy) {
        case SSH2_CLIENT_ID_FALLBACK_DISABLED:
            return "disabled";
        case SSH2_CLIENT_ID_FALLBACK_AGENT:
            return "agent";
        case SSH2_CLIENT_ID_FALLBACK_DEFAULT_KEYS:
            return "default-keys";
        case SSH2_CLIENT_ID_FALLBACK_AGENT_AND_DEFAULT_KEYS:
            return "agent-and-default-keys";
    }
    return "unknown";
}

static const char* ssh2_hostkey_type_name(int type) {
    switch (type) {
        case LIBSSH2_HOSTKEY_TYPE_RSA:
            return "ssh-rsa";
        case LIBSSH2_HOSTKEY_TYPE_DSS:
            return "ssh-dss";
#ifdef LIBSSH2_HOSTKEY_TYPE_ECDSA_256
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_256:
            return "ecdsa-sha2-nistp256";
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_384:
            return "ecdsa-sha2-nistp384";
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_521:
            return "ecdsa-sha2-nistp521";
#endif
#ifdef LIBSSH2_HOSTKEY_TYPE_ED25519
        case LIBSSH2_HOSTKEY_TYPE_ED25519:
            return "ssh-ed25519";
#endif
    }
    return "unknown";
}

//! the SSH names of the host key types that an expected host key can require
static const char* ssh2_expected_host_key_types[] = {
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-ed25519",
};

//! the size of a SHA256 digest in bytes
static constexpr size_t SSH2_SHA256_DIGEST_LEN = 32;
//! the length of a SHA256 digest in base64 without padding, as OpenSSH prints it
static constexpr size_t SSH2_SHA256_B64_LEN = 43;
//! the prefix of an OpenSSH SHA256 fingerprint
static constexpr const char* SSH2_SHA256_FP_PREFIX = "SHA256:";
static constexpr size_t SSH2_SHA256_FP_PREFIX_LEN = 7;

static const char ssh2_b64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

//! returns the given bytes in base64 without padding, as OpenSSH prints fingerprints
static std::string ssh2_base64_nopad(const unsigned char* data, size_t len) {
    std::string rv;
    rv.reserve((len * 4 + 2) / 3);
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < len; ++i) {
        acc = (acc << 8) | data[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            rv.push_back(ssh2_b64_chars[(acc >> bits) & 0x3f]);
        }
        acc &= (1u << bits) - 1;
    }
    if (bits) {
        rv.push_back(ssh2_b64_chars[(acc << (6 - bits)) & 0x3f]);
    }
    return rv;
}

//! returns the value of a base64 character, or -1 if it is none
static int ssh2_base64_value(char c) {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == '+') {
        return 62;
    }
    if (c == '/') {
        return 63;
    }
    return -1;
}

//! decodes the base64 text of a SHA256 digest without padding; only the canonical encoding is accepted
/** @return true if \a str is the canonical unpadded base64 encoding of 32 bytes, which are returned in \a digest
*/
static bool ssh2_decode_sha256_base64(const char* str, size_t len, std::string& digest) {
    if (len != SSH2_SHA256_B64_LEN) {
        return false;
    }
    digest.clear();
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < len; ++i) {
        int v = ssh2_base64_value(str[i]);
        if (v < 0) {
            return false;
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            digest.push_back((char)((acc >> bits) & 0xff));
        }
        acc &= (1u << bits) - 1;
    }
    // 43 characters carry 258 bits: the 2 bits left over must be zero in the canonical encoding
    return digest.size() == SSH2_SHA256_DIGEST_LEN && !acc;
}

//! returns the OpenSSH SHA256 fingerprint of a raw digest: "SHA256:" and the digest in base64 without padding
static std::string ssh2_sha256_fingerprint(const std::string& digest) {
    return std::string(SSH2_SHA256_FP_PREFIX)
        + ssh2_base64_nopad((const unsigned char*)digest.data(), digest.size());
}

static bool ssh2_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

//! parses an expected host key: \c "SHA256:<base64>" or \c "<key-type> SHA256:<base64>"
/** @return 0 for OK, -1 if an exception was raised
*/
static int ssh2_parse_expected_host_key(const char* str, size_t len, std::string& digest, std::string& type,
        ExceptionSink* xsink) {
    // surrounding white space is ignored, as a pasted value can have it
    size_t start = 0;
    while (start < len && ssh2_is_space(str[start])) {
        ++start;
    }
    while (len > start && ssh2_is_space(str[len - 1])) {
        --len;
    }
    // an optional key type, separated from the fingerprint by white space
    size_t fp_start = start;
    type.clear();
    for (size_t i = start; i < len; ++i) {
        if (ssh2_is_space(str[i])) {
            type.assign(str + start, i - start);
            fp_start = i;
            while (fp_start < len && ssh2_is_space(str[fp_start])) {
                ++fp_start;
            }
            break;
        }
    }
    if (!type.empty()) {
        bool found = false;
        for (const char* t : ssh2_expected_host_key_types) {
            if (type == t) {
                found = true;
                break;
            }
        }
        if (!found) {
            xsink->raiseException("SSH2-HOSTKEY-FINGERPRINT-ERROR", "invalid expected host key: the key type before "
                "the fingerprint must be one of ssh-rsa, ssh-dss, ecdsa-sha2-nistp256, ecdsa-sha2-nistp384, "
                "ecdsa-sha2-nistp521 or ssh-ed25519");
            return -1;
        }
    }
    const char* fp = str + fp_start;
    size_t fp_len = len - fp_start;
    for (size_t i = 0; i < fp_len; ++i) {
        if (ssh2_is_space(fp[i])) {
            xsink->raiseException("SSH2-HOSTKEY-FINGERPRINT-ERROR", "invalid expected host key: expected "
                "\"SHA256:<base64>\" or \"<key-type> SHA256:<base64>\", but the value has more than two words");
            return -1;
        }
    }
    if (fp_len < SSH2_SHA256_FP_PREFIX_LEN || strncmp(fp, SSH2_SHA256_FP_PREFIX, SSH2_SHA256_FP_PREFIX_LEN)) {
        xsink->raiseException("SSH2-HOSTKEY-FINGERPRINT-ERROR", "invalid expected host key: the fingerprint must "
            "be an OpenSSH SHA256 fingerprint starting with \"SHA256:\" (as printed by \"ssh-keygen -l\")");
        return -1;
    }
    if (!ssh2_decode_sha256_base64(fp + SSH2_SHA256_FP_PREFIX_LEN, fp_len - SSH2_SHA256_FP_PREFIX_LEN, digest)) {
        xsink->raiseException("SSH2-HOSTKEY-FINGERPRINT-ERROR", "invalid expected host key: the text after "
            "\"SHA256:\" must be the %d-character base64 encoding of a SHA256 digest without padding, as OpenSSH "
            "prints it", (int)SSH2_SHA256_B64_LEN);
        return -1;
    }
    return 0;
}

//! returns the raw SHA256 digest of the session's host key, or an empty string if libssh2 cannot compute it
static std::string ssh2_host_key_sha256(LIBSSH2_SESSION* session) {
#ifdef LIBSSH2_HOSTKEY_HASH_SHA256
    const char* sha256 = libssh2_hostkey_hash(session, LIBSSH2_HOSTKEY_HASH_SHA256);
    if (sha256) {
        return std::string(sha256, SSH2_SHA256_DIGEST_LEN);
    }
#endif
    return std::string();
}

static const char* ssh2_hostkey_decision_exception(const std::string& decision) {
    if (decision == "unknown") {
        return "SSH2-HOSTKEY-UNKNOWN";
    }
    if (decision == "mismatch") {
        return "SSH2-HOSTKEY-MISMATCH";
    }
    if (decision == "revoked") {
        return "SSH2-HOSTKEY-REVOKED";
    }
    if (decision == "store-error") {
        return "SSH2-HOSTKEY-STORE-ERROR";
    }
    if (decision == "invalid-response") {
        return "SSH2-HOSTKEY-INVALID-RESPONSE";
    }
    if (decision == "provider-error") {
        return "SSH2-HOSTKEY-PROVIDER-ERROR";
    }
    if (decision == "timeout") {
        return "SSH2-HOSTKEY-TIMEOUT";
    }
    return "SSH2-HOSTKEY-INVALID-RESPONSE";
}

static bool ssh2_hostkey_decision_success(const std::string& decision) {
    return decision == "matched" || decision == "added" || decision == "accepted-session";
}

static bool ssh2_get_hash_string(const QoreHashNode* h, const char* key, std::string& str, ExceptionSink* xsink) {
    QoreValue v = h->getKeyValue(key);
    if (v.isNothing()) {
        return false;
    }
    QoreStringValueHelper sv(v, QCS_UTF8, xsink);
    if (*xsink) {
        return false;
    }
    str = sv->c_str();
    return true;
}

static QoreHashNode* ssh2_call_host_key_store(QoreObject* store, const QoreHashNode* call_context,
        const QoreHashNode* observed, const char* method, const std::string& sshhost, uint32_t sshport,
        QoreThreadLock& lock, ExceptionSink* xsink) {
    ExceptionSink bxsink;
    ReferenceHolder<QoreListNode> args(new QoreListNode(autoTypeInfo), &bxsink);
    args->push(call_context->refSelf(), &bxsink);
    args->push(observed->refSelf(), &bxsink);
    if (bxsink) {
        bxsink.clear();
        xsink->raiseException("SSH2-HOSTKEY-PROVIDER-ERROR",
            "could not build arguments for host-key store method %s()", method);
        return nullptr;
    }
    ValueHolder rv(&bxsink);
    {
        AutoUnlocker au(lock);
        rv = store->evalMethod(method, *args, &bxsink);
    }
    if (bxsink) {
        bxsink.clear();
        xsink->raiseException("SSH2-HOSTKEY-PROVIDER-ERROR",
            "host-key store method %s() failed while verifying '%s:%d'", method, sshhost.c_str(), sshport);
        return nullptr;
    }
    const QoreHashNode* h = rv->get<QoreHashNode>();
    if (!h) {
        xsink->raiseException("SSH2-HOSTKEY-INVALID-RESPONSE",
            "host-key store method %s() returned %s instead of hash", method, rv->getTypeName());
        return nullptr;
    }
    return h->copy();
}

/**
 * SSH2Client constructor
 *
 * this just prefills the values for connection with hostname and port
 */
SSH2Client::SSH2Client(const char *hostname, const uint32_t port) : sshhost(hostname),
        verify_host_key(ssh2_get_default_verify_host_key()),
        host_key_policy(ssh2_get_default_host_key_policy()), host_key_store(nullptr),
        client_identity_provider(nullptr), client_auth_order(SSH2_CLIENT_AUTH_EXPLICIT_FIRST),
        client_identity_fallback_policy(SSH2_CLIENT_ID_FALLBACK_DISABLED), sshport(port),
        keepalive_interval(QKEEPALIVE_DEFAULT), use_agent(true), explicit_key_files(false),
        explicit_key_data(false), auto_key_files(false), sshauthenticatedwith(0), connect_in_progress(false),
        ssh_session(0) {
    setKeysIntern();
    setKnownHostsIntern();
}

SSH2Client::SSH2Client(QoreURL &url, const uint32_t port) :
    sshhost(url.getHost() ? url.getHost()->getBuffer() : ""),
    sshuser(url.getUserName() ? url.getUserName()->getBuffer() : ""),
    sshpass(url.getPassword() ? url.getPassword()->getBuffer() : ""),
    verify_host_key(ssh2_get_default_verify_host_key()),
    host_key_policy(ssh2_get_default_host_key_policy()),
    host_key_store(nullptr),
    client_identity_provider(nullptr),
    client_auth_order(SSH2_CLIENT_AUTH_EXPLICIT_FIRST),
    client_identity_fallback_policy(SSH2_CLIENT_ID_FALLBACK_DISABLED),
    sshport(port ? port : (uint32_t)url.getPort()),
    keepalive_interval(QKEEPALIVE_DEFAULT),
    use_agent(true),
    explicit_key_files(false),
    explicit_key_data(false),
    auto_key_files(false),
    sshauthenticatedwith(0),
    connect_in_progress(false),
    ssh_session(0) {
    if (!sshport)
        sshport = DEFAULT_SSH_PORT;

    setKeysIntern();
    setKnownHostsIntern();
}

/*
 * close session/connection
 * free resources
 */
SSH2Client::~SSH2Client() {
    QORE_TRACE("SSH2Client::~SSH2Client()");
    printd(5, "SSH2Client::~SSH2Client() this: %p\n", this);

    // disconnect
    disconnectUnlocked(true, DEFAULT_TIMEOUT_MS);
    if (client_identity_provider) {
        client_identity_provider->deref(nullptr);
    }
    if (host_key_store) {
        host_key_store->deref(nullptr);
    }
}

void SSH2Client::setKeysIntern() {
#ifdef HAVE_PWD_H
    if (!process_login) {
        // the login is only what the caller gives: a missing user name is refused when a connection is made
        return;
    }
    // prefill the user and 'estimate' the key files for rsa
    Ssh2ProcessUser user;
    bool found = ssh2_get_process_user(user);

    // set the keys automatically from the current user's information if there is no explicit user (in which case the
    // current user will be set automatically) or if the explicit user is the same as the current user
    if (found && (sshuser.empty() || sshuser == user.name)) {
        // only set keys if the current user has access to the filesystem
        if (!(getProgram()->getParseOptions() & PO_NO_FILESYSTEM)) {
            sshkeys_priv = user.home;
            sshkeys_priv += "/.ssh/id_rsa";
            if (!ssh2_fs_access_allowed_quiet(sshkeys_priv.c_str(), QSEC_READ,
                    "auto-discovering SSH private key file")) {
                printd(5, "SSH2Client::setKeysIntern() skipping automatic setting of keys because sandbox access to '%s' is denied\n", sshkeys_priv.c_str());
                sshkeys_priv.clear();
                return;
            }
            if (!q_path_is_readable(sshkeys_priv.c_str())) {
                printd(5, "SSH2Client::setKeysIntern() skipping automatic setting of keys because '%s' is not readable\n", sshkeys_priv.c_str());
                sshkeys_priv.clear();
                return;
            }
            printd(5, "SSH2Client::setKeysIntern() set priv: '%s'\n", sshkeys_priv.c_str());
            sshkeys_pub = user.home;
            sshkeys_pub += "/.ssh/id_rsa.pub";
            if (!ssh2_fs_access_allowed_quiet(sshkeys_pub.c_str(), QSEC_READ,
                    "auto-discovering SSH public key file")) {
                printd(5, "SSH2Client::setKeysIntern() skipping automatic setting of keys because sandbox access to '%s' is denied\n", sshkeys_pub.c_str());
                sshkeys_priv.clear();
                sshkeys_pub.clear();
                return;
            }
            if (!q_path_is_readable(sshkeys_pub.c_str())) {
                printd(5, "SSH2Client::setKeysIntern() skipping automatic setting of keys because '%s' is not readable\n", sshkeys_pub.c_str());
                sshkeys_priv.clear();
                sshkeys_pub.clear();
                return;
            }
            printd(5, "SSH2Client::setKeysIntern() set pub: '%s'\n", sshkeys_pub.c_str());
            auto_key_files = true;
        }
        if (sshuser.empty()) {
            sshuser = user.name;
            auto_user = true;
        }
    }
#endif
}

int SSH2Client::setProcessLogin(bool enable, ExceptionSink* xsink) {
    // the caller is checked before the client is locked
    bool allowed = !enable || ssh2_caller_may_use_process_login();

    AutoLocker al(m);
    if (sshSessionActiveUnlocked()) {
        xsink->raiseException(SSH2_CONNECTED,
            "usage of SSH2Base::setProcessLogin() is not allowed when connected or connecting");
        return -1;
    }
    if (enable == process_login) {
        if (enable && !allowed) {
            // trusted code allowed it for this client, which sandboxed code uses: the login is only for the user name
            // that the client has now (see setUser()), and the sandbox decides about the key files as for its own
            process_login_fixed_user = true;
            if (auto_key_files
                && (!ssh2_fs_access_allowed_quiet(sshkeys_priv.c_str(), QSEC_READ, "reading SSH private key file")
                    || !ssh2_fs_access_allowed_quiet(sshkeys_pub.c_str(), QSEC_READ, "reading SSH public key file"))) {
                removeAutoKeyFilesUnlocked();
            }
        } else if (enable) {
            process_login_set = true;
        }
        return 0;
    }
    if (!allowed) {
        xsink->raiseException("PERMISSION-DENIED", "code that is sandboxed or acts for sandboxed code cannot let an "
            "SSH2 client log in as the user running the process");
        return -1;
    }

    process_login = enable;
    process_login_set = enable;
    process_login_fixed_user = false;
    if (!enable) {
        // remove what was taken from the user running the process
        removeAutoKeyFilesUnlocked();
        if (auto_user) {
            sshuser.clear();
            auto_user = false;
        }
        return 0;
    }

    // keys that were given stay; the key files are chosen as for a new client
    if (sshkeys_priv.empty() && !explicit_key_data) {
        setKeysIntern();
    }
    // if the automatic ~/.ssh/known_hosts file was omitted because the client was created by sandboxed code,
    // restore it now that trusted code explicitly enabled process login on this client; if there is no such file (the
    // user has no home directory, for example), the client still counts as one without the file
    if (auto_known_hosts_omitted && known_hosts_file.empty()) {
        setKnownHostsIntern();
        auto_known_hosts_omitted = known_hosts_file.empty();
    }
#ifdef HAVE_PWD_H
    // the SSH agent needs the user name also if there are no key files
    if (sshuser.empty()) {
        Ssh2ProcessUser user;
        if (ssh2_get_process_user(user)) {
            sshuser = user.name;
            auto_user = true;
        }
    }
#endif
    return 0;
}

void SSH2Client::removeAutoKeyFilesUnlocked() {
    if (auto_key_files) {
        sshkeys_priv.clear();
        sshkeys_pub.clear();
        auto_key_files = false;
    }
}

void SSH2Client::raiseAuthErrorUnlocked(ExceptionSink* xsink) const {
    if (!xsink) {
        return;
    }
    if (process_login || !sshpass.empty() || !sshkeys_priv.empty() || !sshkeys_priv_data.empty()
        || client_identity_provider) {
        xsink->raiseException("SSH2CLIENT-AUTH-ERROR", "No proper authentication method found");
        return;
    }
    xsink->raiseException("SSH2CLIENT-AUTH-ERROR", "No proper authentication method found: neither a password nor a "
        "key was given, and the login of the user running the process is not used; add a password or a key file (for a "
        "connection, the password in the URL or the \"keyfile\" option)");
}

void SSH2Client::setKnownHostsIntern() {
    std::string explicit_path;
    int mode = ssh2_get_default_known_hosts(explicit_path);

    if (mode == SSH2_KH_DEFAULT_DISABLED) {
        // no implicit known_hosts file; used by embedding applications where the OS user running
        // the process differs from the logical user making the connection, so the OS user's
        // ~/.ssh/known_hosts must not be used
        return;
    }

    if (mode == SSH2_KH_DEFAULT_EXPLICIT) {
        // an explicitly-configured default path is a deliberate choice and is honored regardless
        // of PO_NO_FILESYSTEM (sandboxing is still enforced at actual file-access time)
        known_hosts_file = explicit_path;
        printd(5, "SSH2Client::setKnownHostsIntern() set configured default known_hosts file: '%s'\n", known_hosts_file.c_str());
        return;
    }

    // SSH2_KH_DEFAULT_AUTO: the local OS user's ~/.ssh/known_hosts
#ifdef HAVE_PWD_H
    // do not access the filesystem to find the known_hosts file if filesystem access is not allowed
    if (getProgram()->getParseOptions() & PO_NO_FILESYSTEM) {
        return;
    }
    // the process user's ~/.ssh/known_hosts belongs to the host user; omit it for sandboxed callers and remember
    // that it was omitted so SSH2_HOSTKEY_TOFU_SESSION does not silently weaken verification
    if (!ssh2_caller_may_use_process_login()) {
        auto_known_hosts_omitted = true;
        return;
    }

    // the known_hosts file belongs to the local OS user running the program, not the remote SSH
    // user, so it is resolved independently of sshuser; the file does not need to exist (it will be
    // created on first use with the default SSH2_HOSTKEY_TOFU policy)
    Ssh2ProcessUser user;
    if (ssh2_get_process_user(user) && !user.home.empty()) {
        known_hosts_file = user.home;
        known_hosts_file += "/.ssh/known_hosts";
        printd(5, "SSH2Client::setKnownHostsIntern() set default known_hosts file: '%s'\n", known_hosts_file.c_str());
    }
#endif
}

QoreHashNode* SSH2Client::makeProviderContext(const char* purpose, int timeout_ms, ExceptionSink* xsink) const {
    int64 now_ns = ssh2_get_monotonic_nanos();
    int64 remaining_ns = timeout_ms < 0 ? 0 : (int64)timeout_ms * 1000000LL;
    int64 deadline_ns = remaining_ns ? now_ns + remaining_ns : 0;

    ReferenceHolder<QoreHashNode> ctxt(new QoreHashNode(autoTypeInfo), xsink);
    ctxt->setKeyValue("purpose", new QoreStringNode(purpose), xsink);
    ctxt->setKeyValue("original_host", new QoreStringNode(sshhost), xsink);
    ctxt->setKeyValue("normalized_host", new QoreStringNode(ssh2_normalize_host(sshhost)), xsink);
    ctxt->setKeyValue("port", (int64)sshport, xsink);
    ctxt->setKeyValue("username", sshuser.empty() ? QoreValue() : QoreValue(new QoreStringNode(sshuser)), xsink);
    ctxt->setKeyValue("host_key_policy", new QoreStringNode(ssh2_host_key_policy_name(host_key_policy)), xsink);
    ctxt->setKeyValue("client_auth_order", new QoreStringNode(ssh2_client_auth_order_name(client_auth_order)),
        xsink);
    ctxt->setKeyValue("client_identity_fallback_policy",
        new QoreStringNode(ssh2_client_identity_fallback_policy_name(client_identity_fallback_policy)), xsink);
    ctxt->setKeyValue("deadline_ns", deadline_ns, xsink);
    ctxt->setKeyValue("remaining_ns", remaining_ns, xsink);
    if (*xsink) {
        return nullptr;
    }
    return ctxt.release();
}

QoreHashNode* SSH2Client::makeObservedHostKeyInfo(const char* hostkey, size_t hostkey_len, int hostkey_type,
        ExceptionSink* xsink) const {
    ReferenceHolder<QoreHashNode> key(new QoreHashNode(autoTypeInfo), xsink);
    key->setKeyValue("algorithm", new QoreStringNode(ssh2_hostkey_type_name(hostkey_type)), xsink);
    SimpleRefHolder<BinaryNode> blob(new BinaryNode);
    blob->append(hostkey, hostkey_len);
    key->setKeyValue("public_key_blob", blob.release(), xsink);
    key->setKeyValue("source_kind", new QoreStringNode("transport"), xsink);
    if (*xsink) {
        return nullptr;
    }
    return key.release();
}

int SSH2Client::verifyHostKeyWithStore(QoreObject* store, const char* hostkey, size_t hostkey_len, int hostkey_type,
        int timeout_ms, ExceptionSink* xsink, bool require_known, bool pinned) {
    ReferenceHolder<QoreHashNode> ctxt(makeProviderContext("host-key-verify", timeout_ms, xsink), xsink);
    ReferenceHolder<QoreHashNode> observed(makeObservedHostKeyInfo(hostkey, hostkey_len, hostkey_type, xsink), xsink);
    if (*xsink) {
        return -1;
    }

    ReferenceHolder<QoreHashNode> decision(ssh2_call_host_key_store(store, *ctxt, *observed, "verifyHostKey",
        sshhost, sshport, m, xsink), xsink);
    if (*xsink) {
        return -1;
    }

    std::string decision_name;
    if (!decision || !ssh2_get_hash_string(*decision, "decision", decision_name, xsink)) {
        if (!*xsink) {
            xsink->raiseException("SSH2-HOSTKEY-INVALID-RESPONSE",
                "host-key store verifyHostKey() response has no decision string");
        }
        return -1;
    }

    if (require_known && decision_name != "matched") {
        xsink->raiseException("SSH2-HOSTKEY-UNVERIFIED", "the host key store did not match an enrolled key");
        return -1;
    }
    if (ssh2_hostkey_decision_success(decision_name)) {
        known_host_key_matched = decision_name == "matched";
        return 0;
    }

    // a key that the store does not know and that is the expected host key of this object (already checked) is
    // accepted for this connection under every policy: the expected key takes the place of the policy for unknown
    // keys, and nothing is enrolled in the store (module-ssh2 issue 135)
    if (pinned && decision_name == "unknown") {
        return 0;
    }

    if (decision_name == "unknown"
            && (host_key_policy == SSH2_HOSTKEY_TOFU || host_key_policy == SSH2_HOSTKEY_TOFU_SESSION)) {
        ReferenceHolder<QoreHashNode> accept_ctxt(makeProviderContext("host-key-accept", timeout_ms, xsink), xsink);
        if (*xsink) {
            return -1;
        }
        decision = ssh2_call_host_key_store(store, *accept_ctxt, *observed, "acceptHostKeyIfAbsent", sshhost,
            sshport, m, xsink);
        if (*xsink) {
            return -1;
        }
        decision_name.clear();
        if (!decision || !ssh2_get_hash_string(*decision, "decision", decision_name, xsink)) {
            if (!*xsink) {
                xsink->raiseException("SSH2-HOSTKEY-INVALID-RESPONSE",
                    "host-key store acceptHostKeyIfAbsent() response has no decision string");
            }
            return -1;
        }
        if (ssh2_hostkey_decision_success(decision_name)) {
            return 0;
        }
    }

    const char* ex = ssh2_hostkey_decision_exception(decision_name);
    xsink->raiseException(new QoreStringNode(ex),
        new QoreStringNodeMaker("host-key store rejected host key for '%s:%d' with decision %s",
            sshhost.c_str(), sshport, decision_name.c_str()), decision ? decision.release() : QoreValue());
    return -1;
}

/**
 * disconnect from the server if connected
 *
 * if force is not 0 then there will be no exception written.
 *
 * return 0 on ok.
 * sets errno
 */
int SSH2Client::disconnectUnlocked(bool force, int timeout_ms, AbstractDisconnectionHelper* adh, ExceptionSink *xsink) {
#ifdef HAVE_LIBSSH2_FORWARD_LISTEN
    // cancel all active listeners
    for (listener_set_t::iterator it = listener_set.begin(); it != listener_set.end(); ) {
        SSH2Listener* sl = *it;
        ++it;
        sl->cancelUnlocked(timeout_ms);
    }
    listener_set.clear();
#endif

    // close all open channels; a closed channel is no longer registered, since it can be destroyed at any time
    // afterwards without the lock (its destructor only deregisters an open channel)
    for (channel_set_t::iterator i = channel_set.begin(), e = channel_set.end(); i != e; ++i) {
        (*i)->closeUnlocked(timeout_ms);
    }
    channel_set.clear();

    if (!ssh_session) {
        if (!force) {
            errno = EINVAL;
            xsink && xsink->raiseException(SSH2CLIENT_NOT_CONNECTED, "disconnect(): %s", strerror(errno));
        }
    } else {
        if (adh)
            adh->preDisconnect();

        setBlockingUnlocked(false);

        // close ssh session if not null
        int rc;
        while (mustRepeatUnlocked(rc = libssh2_session_disconnect(ssh_session, (char*)"qore program disconnect"))) {
            if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, "SSSHCLIENT-DISCONNECT", "SSHClient::disconnect", timeout_ms, true))
                break;
        }

        while (mustRepeatUnlocked(rc = libssh2_session_free(ssh_session))) {
            // a wait that fails shuts the connection down, so that the next call frees libssh2's session
            waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, "SSSHCLIENT-DISCONNECT", "SSHClient::disconnect",
                timeout_ms, true);
        }

        ssh_session = 0;
    }

    if (sshauthenticatedwith)
        sshauthenticatedwith = 0;

    // the session no longer uses the descriptor
    closeTransportUnlocked();
    return 0;
}

/**
 * return 1 if we think we are connected
 */
int SSH2Client::sshConnectedUnlocked() {
    // the socket is closed with the session still allocated when the async I/O controller closes the connection
    // (closeIo()); the session is freed by the next connect or disconnect
    return (ssh_session && !connect_in_progress && socket.isOpen() ? 1 : 0);
}

int SSH2Client::sshConnected() {
    AutoLocker al(m);

    return sshConnectedUnlocked();
}

QoreObject* SSH2Client::registerChannelUnlocked(LIBSSH2_CHANNEL *channel) {
    return new QoreObject(QC_SSH2CHANNEL, getProgram(), registerChannelUnlockedRaw(channel));
}

SSH2Channel* SSH2Client::registerChannelUnlockedRaw(LIBSSH2_CHANNEL *channel) {
    SSH2Channel* chan = new SSH2Channel(channel, this);
    channel_set.insert(chan);
    return chan;
}

const char *SSH2Client::getHost() {
    return sshhost.c_str();
}

const uint32_t SSH2Client::getPort() {
    return sshport;
}

const char *SSH2Client::getAuthenticatedWith() {
    return sshauthenticatedwith;
}

void SSH2Client::deref(ExceptionSink *xsink) {
    if (ROdereference()) {
#ifdef _QORE_HAS_SOCKET_PERF_API
        // this function is only exported in versions of qore with the socket performance API
        // and must be called before the QoreSocket object is destroyed
        socket.cleanup(xsink);
#endif
        delete this;
    }
}

int SSH2Client::setUser(const char *user) {
    // the caller is checked before the client is locked
    bool allowed = ssh2_caller_may_use_process_login();

    AutoLocker al(m);

    if (sshSessionActiveUnlocked()) {
        return -1;
    }

    if ((process_login_fixed_user || (process_login_set && !allowed)) && sshuser != user) {
        // the login of the process was allowed only for the user name that the client had: trusted code allowed it for
        // this client and sandboxed code uses it, or sets another name.  The default of the process is not concerned
        process_login = false;
        process_login_set = false;
        process_login_fixed_user = false;
        removeAutoKeyFilesUnlocked();
    }
    sshuser = user;
    auto_user = false;
    return 0;
}

const char *SSH2Client::getUser() {
    return sshuser.c_str();
}

int SSH2Client::setPassword(const char *pwd) {
    AutoLocker al(m);

    if (sshSessionActiveUnlocked()) {
        return -1;
    }

    sshpass = pwd;
    return 0;
}

const char* SSH2Client::getPassword() {
    return sshpass.c_str();
}

int SSH2Client::setKnownHostsFile(const char* path, ExceptionSink* xsink) {
    AutoLocker al(m);
    if (sshSessionActiveUnlocked()) {
        xsink->raiseException(SSH2_CONNECTED,
            "usage of SSH2Base::setKnownHostsFile() is not allowed when connected or connecting");
        return -1;
    }
    // the path is checked against the sandbox of the calling code when it is set, as the key files are, so that a
    // path that the sandbox denies is refused before any connection is made; it is checked again when it is used
    if (path && *path && ssh2_check_fs_access(path, QSEC_READ, "reading known_hosts file", xsink)) {
        return -1;
    }
    known_hosts_file = path ? path : "";
    auto_known_hosts_omitted = false;
    return 0;
}

int SSH2Client::setKeys(const char *priv, const char *pub, ExceptionSink* xsink) {
    AutoLocker al(m);

    if (sshSessionActiveUnlocked()) {
        xsink->raiseException(SSH2_CONNECTED,
            "usage of SSH2Base::setKeys() is not allowed when connected or connecting");
        return -1;
    }

    sshkeys_priv.clear();
    sshkeys_pub.clear();
    explicit_key_files = false;
    auto_key_files = false;

    // if the strings are null then ignore
    if (priv && strlen(priv)) {
        sshkeys_priv = priv;
        if (ssh2_check_fs_access(sshkeys_priv.c_str(), QSEC_READ, "reading SSH private key file", xsink)) {
            sshkeys_priv.clear();
            return -1;
        }

#ifdef _QORE_HAS_PATH_IS_READABLE
        if (!q_path_is_readable(sshkeys_priv.c_str())) {
            xsink->raiseException("SSH2-SETKEYS-ERROR", "private key '%s' is not readable", sshkeys_priv.c_str());
            sshkeys_priv.clear();
            return -1;
        }
#endif

        if (pub) {
            sshkeys_pub = pub;
        } else {
            sshkeys_pub = priv;
            sshkeys_pub += ".pub";
        }

        if (ssh2_check_fs_access(sshkeys_pub.c_str(), QSEC_READ, "reading SSH public key file", xsink)) {
            sshkeys_priv.clear();
            sshkeys_pub.clear();
            return -1;
        }

#ifdef _QORE_HAS_PATH_IS_READABLE
        if (!q_path_is_readable(sshkeys_pub.c_str())) {
            xsink->raiseException("SSH2-SETKEYS-ERROR", "public key '%s' is not readable", sshkeys_pub.c_str());
            sshkeys_priv.clear();
            sshkeys_pub.clear();
            return -1;
        }
#endif

    }
    if (!sshkeys_priv.empty() && !sshkeys_pub.empty()) {
        explicit_key_files = true;
    }
    return 0;
}

const char *SSH2Client::getKeyPriv() {
    return sshkeys_priv.c_str();
}

const char *SSH2Client::getKeyPub() {
    return sshkeys_pub.c_str();
}

QoreStringNode *SSH2Client::fingerprintUnlocked() {
    if (!sshConnectedUnlocked())
        return 0;

    const char *fingerprint = libssh2_hostkey_hash(ssh_session, LIBSSH2_HOSTKEY_HASH_MD5);

    if (!fingerprint)
        return 0;

    QoreStringNode *fpstr = new QoreStringNode;
    fpstr->sprintf("%02X", (unsigned char)fingerprint[0]);
    for (int i = 1; i < 16; i++)
        fpstr->sprintf(":%02X", (unsigned char)fingerprint[i]);
    return fpstr;
}

/**
 * return the fingerprint given from the server as md5 string
 */
QoreStringNode *SSH2Client::fingerprint() {
    AutoLocker al(m);

    return fingerprintUnlocked();
}

static void kbd_callback(const char *name, int name_len,
        const char *instruction, int instruction_len, int num_prompts,
        const LIBSSH2_USERAUTH_KBDINT_PROMPT *prompts,
        LIBSSH2_USERAUTH_KBDINT_RESPONSE *responses,
        void **abstract) {
    const char *password = keyboardPassword.get();
    //printd(5, "kdb_callback() num_prompts=%d pass=%s\n", num_prompts, password);
    if (num_prompts == 1) {
        responses[0].text = strdup(password);
        responses[0].length = strlen(password);
    }
} /* kbd_callback */

int SSH2Client::holdSessionDescriptorUnlocked(const char* meth, ExceptionSink* xsink) {
    int fd = socket.getDescriptorForLibrary();
    if (fd < 0 || socket.holdDescriptor(fd, session_fd_hold)) {
        xsink && xsink->raiseException(SSH2CLIENT_CONNECT_ERROR, "the connection was closed while it was being "
            "established in %s()", meth);
        return -1;
    }
    session_fd = fd;
    shut_repeats = -1;
    return 0;
}

int SSH2Client::startupUnlocked() {
    // the descriptor that the session's hold keeps open, not one read again: a reconnect in another thread could
    // have given the socket another descriptor meanwhile
    assert(session_fd >= 0);
#ifdef HAVE_LIBSSH2_SESSION_HANDSHAKE
    return libssh2_session_handshake(ssh_session, session_fd);
#else
    return libssh2_session_startup(ssh_session, session_fd);
#endif
}

int Ssh2AgentHelper::init() {
#ifdef HAVE_LIBSSH2_AGENT_API
    assert(!agent);
#ifndef _Q_WINDOWS
    // the agent's socket is named by SSH_AUTH_SOCK, which libssh2 reads with getenv(); it is read here under the
    // process environment lock instead, as other threads can change the environment meanwhile
    QoreEnvironmentValue auth_sock("SSH_AUTH_SOCK");
    if (!auth_sock || auth_sock.str().empty()) {
        // there is no agent to connect to
        return -1;
    }
    // the agent is a local UNIX socket that holds the process user's identities: it is used only if the caller
    // could connect to it itself; otherwise there is no agent for the caller
    if (!ssh2_fs_access_allowed_quiet(auth_sock.c_str(), QSEC_READ | QSEC_WRITE, "connecting to the SSH agent")) {
        printd(5, "Ssh2AgentHelper::init() the sandbox denies the SSH agent socket '%s'\n", auth_sock.c_str());
        return -1;
    }
    {
        ExceptionSink xsink;
        if (ssh2_check_unix_socket_access(auth_sock.c_str(), false, &xsink)) {
            xsink.clear();
            printd(5, "Ssh2AgentHelper::init() the network sandbox denies the SSH agent socket '%s'\n",
                auth_sock.c_str());
            return -1;
        }
    }
#endif
    agent = libssh2_agent_init(session);
    if (!agent) {
        return -1;
    }
    int rc;
#ifdef _Q_WINDOWS
    rc = libssh2_agent_connect(agent);
#elif defined(HAVE_LIBSSH2_AGENT_SET_IDENTITY_PATH)
    // with the path set, libssh2 does not read the environment
    libssh2_agent_set_identity_path(agent, auth_sock.c_str());
    rc = libssh2_agent_connect(agent);
#else
    {
        // libssh2 reads SSH_AUTH_SOCK itself; the connection to the local agent socket is short
        QoreEnvironmentReadLock env_lock;
        rc = libssh2_agent_connect(agent);
    }
#endif
    if (rc) {
        reset();
        return -1;
    }
    connected = true;
    if (libssh2_agent_list_identities(agent)) {
        reset();
        return -1;
    }
    return 0;
#else
    return -1;
#endif
}

int Ssh2AgentHelper::nextIdentity() {
#ifdef HAVE_LIBSSH2_AGENT_API
    assert(agent);
    if (identity) {
        prev_identity = identity;
    }
    if (libssh2_agent_get_identity(agent, &identity, prev_identity)) {
        identity = nullptr;
        return 1;
    }
    ++identity_count;
    return 0;
#else
    return 1;
#endif
}

int Ssh2AgentHelper::userauth(const char* user) {
#ifdef HAVE_LIBSSH2_AGENT_API
    assert(agent);
    assert(identity);
    return libssh2_agent_userauth(agent, user, identity);
#else
    return -1;
#endif
}

void Ssh2AgentHelper::reset() {
#ifdef HAVE_LIBSSH2_AGENT_API
    if (agent) {
        if (connected) {
            libssh2_agent_disconnect(agent);
            connected = false;
        }
        libssh2_agent_free(agent);
        agent = nullptr;
    }
    identity = prev_identity = nullptr;
#endif
}

int SSH2Client::tryAgentAuth(int timeout_ms, bool& loggedin, ExceptionSink* xsink) {
#ifdef HAVE_LIBSSH2_AGENT_API
    printd(5, "SSH2Client::connect(): trying SSH agent authentication\n");

    Ssh2AgentHelper agent(ssh_session);
    if (agent.init()) {
        printd(5, "SSH agent authentication failed or agent not available\n");
        return 0;
    }

    while (!agent.nextIdentity()) {
        if (qore_check_cancel(xsink, "SSH2Client::connect")) {
            // the agent must be released before the session it was created from is freed
            agent.reset();
            disconnectUnlocked(true, timeout_ms);
            return -1;
        }
        int rc;
        while ((rc = agent.userauth(sshuser.c_str())) == LIBSSH2_ERROR_EAGAIN) {
            if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, SSH2_ERROR, "SSH2Client::connect", timeout_ms)) {
                // the agent must be released before the session it was created from is freed
                agent.reset();
                disconnectUnlocked(true, timeout_ms);
                return -1;
            }
        }
        if (!rc) {
            loggedin = true;
            sshauthenticatedwith = "agent";
            printd(5, "SSH agent authentication succeeded\n");
            break;
        }
    }

#ifdef DEBUG
    if (!loggedin) {
        printd(5, "SSH agent authentication failed or agent not available\n");
    }
#endif
#endif
    return 0;
}

void SSH2Client::buildAuthPlanUnlocked(const char* userauthlist, ssh2_auth_plan_t& plan) {
    auth_methods = userauthlist ? userauthlist : "";

    bool provider_configured = client_identity_provider;
    bool fallback_agent_allowed = !provider_configured
        || client_identity_fallback_policy == SSH2_CLIENT_ID_FALLBACK_AGENT
        || client_identity_fallback_policy == SSH2_CLIENT_ID_FALLBACK_AGENT_AND_DEFAULT_KEYS;
    bool fallback_default_keys_allowed = !provider_configured
        || client_identity_fallback_policy == SSH2_CLIENT_ID_FALLBACK_DEFAULT_KEYS
        || client_identity_fallback_policy == SSH2_CLIENT_ID_FALLBACK_AGENT_AND_DEFAULT_KEYS;
    bool publickey_auth_available = publicKeyAuthAvailableUnlocked();
    bool explicit_file_keys_available = publickey_auth_available && explicit_key_files && !sshkeys_priv.empty()
        && !sshkeys_pub.empty();
    bool default_file_keys_available = publickey_auth_available && auto_key_files && !sshkeys_priv.empty()
        && !sshkeys_pub.empty();

    // in-memory keys set with setKeysFromData()
    bool key_data_available = publickey_auth_available && !sshkeys_priv_data.empty();
#ifndef HAVE_LIBSSH2_PUBLICKEY_FROMMEMORY
    // this build of the module cannot authenticate with in-memory keys
    key_data_available = false;
#endif

    // only try password authentication if we have a password
    bool password_available = !sshpass.empty() && userauthlist && strstr(userauthlist, "password");
    bool keyboard_available = !sshpass.empty() && userauthlist && strstr(userauthlist, "keyboard-interactive");

    // the passphrase used with in-memory keys; the key passphrase takes precedence over the
    // connection password
    const char* key_data_passphrase = sshkeys_passphrase.empty()
        ? (sshpass.empty() ? "" : sshpass.c_str())
        : sshkeys_passphrase.c_str();

    if (provider_configured) {
        if (client_auth_order == SSH2_CLIENT_AUTH_PROVIDER_FIRST) {
            plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::PROVIDER));
        }
        if (explicit_key_data && key_data_available) {
            plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::PUBKEY_MEMORY, sshkeys_pub_data.c_str(),
                sshkeys_pub_data.size(), sshkeys_priv_data.c_str(), sshkeys_priv_data.size(),
                key_data_passphrase));
        }
        if (explicit_file_keys_available) {
            plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::PUBKEY_FILE, sshkeys_pub.c_str(),
                sshkeys_pub.size(), sshkeys_priv.c_str(), sshkeys_priv.size(), sshpass.c_str()));
        }
        if (client_auth_order != SSH2_CLIENT_AUTH_PROVIDER_FIRST) {
            plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::PROVIDER));
        }
        if (process_login && use_agent && fallback_agent_allowed && publickey_auth_available) {
            plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::AGENT));
        }
        if (fallback_default_keys_allowed && default_file_keys_available) {
            plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::PUBKEY_FILE, sshkeys_pub.c_str(),
                sshkeys_pub.size(), sshkeys_priv.c_str(), sshkeys_priv.size(), sshpass.c_str()));
        }
    } else {
        if (process_login && use_agent && publickey_auth_available) {
            plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::AGENT));
        }
        if (key_data_available) {
            plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::PUBKEY_MEMORY, sshkeys_pub_data.c_str(),
                sshkeys_pub_data.size(), sshkeys_priv_data.c_str(), sshkeys_priv_data.size(),
                key_data_passphrase));
        }
        if (publickey_auth_available && !sshkeys_priv.empty() && !sshkeys_pub.empty()) {
            plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::PUBKEY_FILE, sshkeys_pub.c_str(),
                sshkeys_pub.size(), sshkeys_priv.c_str(), sshkeys_priv.size(), sshpass.c_str()));
        }
    }

    if (publickey_auth_available && sshkeys_priv.empty()) {
        printd(5, "no publickey authentication attempted: priv: '%s' pub: '%s'\n",
            sshkeys_priv.empty() ? "n/a" : sshkeys_priv.c_str(), sshkeys_pub.empty() ? "n/a" : sshkeys_pub.c_str());
    }

    // try password and keyboard-interactive last if a password was given
    if (password_available) {
        plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::PASSWORD));
    }
    if (keyboard_available) {
        plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::KEYBOARD_INTERACTIVE));
    }
}

int SSH2Client::checkAuthAttemptAccessUnlocked(const Ssh2AuthAttempt& attempt, int timeout_ms,
        ExceptionSink* xsink) {
    if (attempt.kind != Ssh2AuthAttempt::PUBKEY_FILE) {
        return 0;
    }

    if (ssh2_check_fs_access(attempt.priv_key.c_str(), QSEC_READ, "reading SSH private key file", xsink)) {
        disconnectUnlocked(true, timeout_ms);
        return -1;
    }
    if (!attempt.pub_key.empty()
            && ssh2_check_fs_access(attempt.pub_key.c_str(), QSEC_READ, "reading SSH public key file", xsink)) {
        disconnectUnlocked(true, timeout_ms);
        return -1;
    }
    return 0;
}

int SSH2Client::authCallUnlocked(const Ssh2AuthAttempt& attempt) {
    switch (attempt.kind) {
        case Ssh2AuthAttempt::PASSWORD:
            printd(5, "SSH2Client::connect(): try user/pass auth: %s/<redacted>\n", sshuser.c_str());
            return libssh2_userauth_password(ssh_session, sshuser.c_str(), sshpass.c_str());

        case Ssh2AuthAttempt::KEYBOARD_INTERACTIVE:
            printd(5, "SSH2Client::connect(): try user/pass with keyboard-interactive auth: %s/<redacted>\n",
                sshuser.c_str());
            // thread-local storage for the password for fake keyboard-interactive authentication
            keyboardPassword.set(sshpass.c_str());
            return libssh2_userauth_keyboard_interactive(ssh_session, sshuser.c_str(), &kbd_callback);

        case Ssh2AuthAttempt::PUBKEY_FILE:
            printd(5, "SSH2Client::connect(): try pubkey auth: %s %s\n", attempt.priv_key.c_str(),
                attempt.pub_key.empty() ? "n/a" : attempt.pub_key.c_str());
            return libssh2_userauth_publickey_fromfile(ssh_session, sshuser.c_str(),
                attempt.pub_key.empty() ? nullptr : attempt.pub_key.c_str(), attempt.priv_key.c_str(),
                attempt.passphrase.c_str());

        case Ssh2AuthAttempt::PUBKEY_MEMORY:
#ifdef HAVE_LIBSSH2_PUBLICKEY_FROMMEMORY
            printd(5, "SSH2Client::connect(): try publickey auth from memory\n");
            return libssh2_userauth_publickey_frommemory(ssh_session, sshuser.c_str(), sshuser.size(),
                attempt.pub_key.empty() ? nullptr : attempt.pub_key.c_str(), attempt.pub_key.size(),
                attempt.priv_key.c_str(), attempt.priv_key.size(), attempt.passphrase.c_str());
#else
            break;
#endif

        default:
            break;
    }

    // AGENT and PROVIDER attempts are not single libssh2 calls and must not be passed here
    assert(false);
    return LIBSSH2_ERROR_INVAL;
}

int SSH2Client::runAuthAttemptUnlocked(const Ssh2AuthAttempt& attempt, int timeout_ms, bool& loggedin,
        ExceptionSink* xsink) {
    assert(!loggedin);

    switch (attempt.kind) {
        case Ssh2AuthAttempt::AGENT:
            return tryAgentAuth(timeout_ms, loggedin, xsink);

        case Ssh2AuthAttempt::PROVIDER:
            return tryProviderAuth(timeout_ms, loggedin, xsink);

        default:
            break;
    }

    if (checkAuthAttemptAccessUnlocked(attempt, timeout_ms, xsink)) {
        return -1;
    }

    int rc;
    while ((rc = authCallUnlocked(attempt)) == LIBSSH2_ERROR_EAGAIN) {
        if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, SSH2_ERROR, "SSH2Client::connect", timeout_ms)) {
            disconnectUnlocked(true, timeout_ms); // clean up connection
            return -1;
        }
    }
    if (!rc) {
        loggedin = true;
        setAuthenticatedWithUnlocked(attempt);
        printd(5, "%s authentication succeeded\n", attempt.getAuthenticatedWith());
    } else {
        printd(5, "%s authentication failed\n", attempt.getAuthenticatedWith());
    }
    return 0;
}

QoreListNode* SSH2Client::getProviderCandidatesUnlocked(int timeout_ms, ExceptionSink* xsink) {
    assert(client_identity_provider);

    ReferenceHolder<QoreObject> provider(client_identity_provider->objectRefSelf(), xsink);
    ReferenceHolder<QoreHashNode> ctxt(makeProviderContext("client-identity", timeout_ms, xsink), xsink);
    if (*xsink) {
        return nullptr;
    }

    ExceptionSink bxsink;
    ReferenceHolder<QoreListNode> args(new QoreListNode(autoTypeInfo), &bxsink);
    args->push(ctxt->refSelf(), &bxsink);
    if (bxsink) {
        bxsink.clear();
        xsink->raiseException("SSH2-CLIENT-IDENTITY-PROVIDER-ERROR",
            "could not build arguments for client identity provider");
        return nullptr;
    }

    ValueHolder rv(&bxsink);
    {
        AutoUnlocker au(m);
        rv = provider->evalMethod("getClientIdentityCandidates", *args, &bxsink);
    }
    if (bxsink) {
        bxsink.clear();
        xsink->raiseException("SSH2-CLIENT-IDENTITY-PROVIDER-ERROR",
            "client identity provider failed while resolving candidates for '%s:%d'", sshhost.c_str(), sshport);
        return nullptr;
    }

    const QoreListNode* candidates = rv->get<const QoreListNode>();
    if (!candidates) {
        xsink->raiseException("SSH2-CLIENT-IDENTITY-INVALID-RESPONSE",
            "client identity provider returned %s instead of list", rv->getTypeName());
        return nullptr;
    }

    return candidates->listRefSelf();
}

int SSH2Client::resolveProviderCandidateUnlocked(const QoreListNode* candidates, size_t i, int timeout_ms,
        ssh2_auth_plan_t& plan, ExceptionSink* xsink) {
    assert(client_identity_provider);

    QoreValue candidate_value = candidates->retrieveEntry(i);
    const QoreHashNode* candidate = candidate_value.get<const QoreHashNode>();
    if (!candidate) {
        xsink->raiseException("SSH2-CLIENT-IDENTITY-INVALID-RESPONSE",
            "client identity provider candidate %lu is %s instead of hash", (unsigned long)i,
            candidate_value.getTypeName());
        return -1;
    }

    std::string kind;
    if (!ssh2_get_hash_string(candidate, "kind", kind, xsink)) {
        if (!*xsink) {
            xsink->raiseException("SSH2-CLIENT-IDENTITY-INVALID-RESPONSE",
                "client identity provider candidate %lu has no kind string", (unsigned long)i);
        }
        return -1;
    }
    QoreValue optional_value = candidate->getKeyValue("optional");
    bool optional = optional_value.isNothing() ? false : optional_value.getAsBool();

    if (kind == "agent") {
        if (publicKeyAuthAvailableUnlocked()) {
            plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::AGENT));
        }
        return 0;
    }

    if (kind == "file") {
        std::string path;
        if (!ssh2_get_hash_string(candidate, "path", path, xsink)) {
            if (!*xsink) {
                xsink->raiseException("SSH2-CLIENT-IDENTITY-INVALID-RESPONSE",
                    "client identity provider file candidate %lu has no path string", (unsigned long)i);
            }
            return -1;
        }
        plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::PUBKEY_FILE, nullptr, 0, path.c_str(), path.size(),
            sshpass.c_str()));
        return 0;
    }

    if (kind != "in-memory" && kind != "reference") {
        xsink->raiseException("SSH2-CLIENT-IDENTITY-INVALID-RESPONSE",
            "client identity provider candidate %lu has unsupported kind '%s'", (unsigned long)i,
            kind.c_str());
        return -1;
    }

    ReferenceHolder<QoreObject> provider(client_identity_provider->objectRefSelf(), xsink);
    ReferenceHolder<QoreHashNode> ctxt(makeProviderContext("client-identity", timeout_ms, xsink), xsink);
    if (*xsink) {
        return -1;
    }

    ExceptionSink mxsink;
    ReferenceHolder<QoreListNode> material_args(new QoreListNode(autoTypeInfo), &mxsink);
    material_args->push(ctxt->refSelf(), &mxsink);
    material_args->push(candidate->refSelf(), &mxsink);
    if (mxsink) {
        mxsink.clear();
        xsink->raiseException("SSH2-CLIENT-IDENTITY-PROVIDER-ERROR",
            "could not build arguments for client identity provider material lookup");
        return -1;
    }

    ValueHolder material_value(&mxsink);
    {
        AutoUnlocker au(m);
        material_value = provider->evalMethod("getPrivateKeyMaterial", *material_args, &mxsink);
    }
    if (mxsink) {
        mxsink.clear();
        if (optional) {
            printd(5, "optional client identity candidate %lu failed during material lookup\n",
                (unsigned long)i);
            return 0;
        }
        xsink->raiseException("SSH2-CLIENT-IDENTITY-PROVIDER-ERROR",
            "client identity provider failed while resolving private key material for candidate %lu",
            (unsigned long)i);
        return -1;
    }

    const QoreHashNode* material = material_value->get<const QoreHashNode>();
    if (!material) {
        xsink->raiseException("SSH2-CLIENT-IDENTITY-INVALID-RESPONSE",
            "client identity provider material for candidate %lu is %s instead of hash",
            (unsigned long)i, material_value->getTypeName());
        return -1;
    }

    std::string material_kind;
    if (!ssh2_get_hash_string(material, "kind", material_kind, xsink)) {
        if (!*xsink) {
            xsink->raiseException("SSH2-CLIENT-IDENTITY-INVALID-RESPONSE",
                "client identity provider material for candidate %lu has no kind string",
                (unsigned long)i);
        }
        return -1;
    }

    if (material_kind == "file") {
        std::string path;
        if (!ssh2_get_hash_string(material, "path", path, xsink)) {
            if (!*xsink) {
                xsink->raiseException("SSH2-CLIENT-IDENTITY-INVALID-RESPONSE",
                    "client identity provider file material for candidate %lu has no path string",
                    (unsigned long)i);
            }
            return -1;
        }
        plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::PUBKEY_FILE, nullptr, 0, path.c_str(), path.size(),
            sshpass.c_str()));
        return 0;
    }

    if (material_kind == "text") {
        std::string private_key;
        if (!ssh2_get_hash_string(material, "private_key_text", private_key, xsink)) {
            if (!*xsink) {
                xsink->raiseException("SSH2-CLIENT-IDENTITY-INVALID-RESPONSE",
                    "client identity provider text material for candidate %lu has no private_key_text string",
                    (unsigned long)i);
            }
            return -1;
        }
        std::string public_key;
        bool has_public_key = ssh2_get_hash_string(material, "public_key_text", public_key, xsink);
        if (*xsink) {
            return -1;
        }
        addMemoryKeyAttemptUnlocked(has_public_key ? public_key.c_str() : nullptr,
            has_public_key ? public_key.size() : 0, private_key.c_str(), private_key.size(), plan);
        return 0;
    }

    if (material_kind == "data") {
        QoreValue private_key_value = material->getKeyValue("private_key_data");
        const BinaryNode* private_key = private_key_value.get<const BinaryNode>();
        if (!private_key) {
            xsink->raiseException("SSH2-CLIENT-IDENTITY-INVALID-RESPONSE",
                "client identity provider data material for candidate %lu has no private_key_data binary",
                (unsigned long)i);
            return -1;
        }
        std::string public_key;
        bool has_public_key = ssh2_get_hash_string(material, "public_key_text", public_key, xsink);
        if (*xsink) {
            return -1;
        }
        addMemoryKeyAttemptUnlocked(has_public_key ? public_key.c_str() : nullptr,
            has_public_key ? public_key.size() : 0, (const char*)private_key->getPtr(), private_key->size(),
            plan);
        return 0;
    }

    if (optional) {
        printd(5, "optional client identity candidate %lu returned unsupported material kind '%s'\n",
            (unsigned long)i, material_kind.c_str());
        return 0;
    }
    xsink->raiseException("SSH2-CLIENT-IDENTITY-INVALID-RESPONSE",
        "client identity provider material for candidate %lu has unsupported kind '%s'",
        (unsigned long)i, material_kind.c_str());
    return -1;
}

void SSH2Client::addMemoryKeyAttemptUnlocked(const char* pub, size_t pub_len, const char* priv, size_t priv_len,
        ssh2_auth_plan_t& plan) const {
#ifdef HAVE_LIBSSH2_PUBLICKEY_FROMMEMORY
    if (!priv || !priv_len) {
        return;
    }
    plan.push_back(Ssh2AuthAttempt(Ssh2AuthAttempt::PUBKEY_MEMORY, pub, pub_len, priv, priv_len, ""));
#endif
}

int SSH2Client::tryProviderAuth(int timeout_ms, bool& loggedin, ExceptionSink* xsink) {
    if (!publicKeyAuthAvailableUnlocked()) {
        return 0;
    }

    ReferenceHolder<QoreListNode> candidates(getProviderCandidatesUnlocked(timeout_ms, xsink), xsink);
    if (!candidates) {
        return -1;
    }

    for (size_t i = 0, e = candidates->size(); i < e && !loggedin; ++i) {
        if (!(i % 100) && qore_check_cancel(xsink, "SSH2Client::connect")) {
            disconnectUnlocked(true, timeout_ms);
            return -1;
        }

        ssh2_auth_plan_t sub_plan;
        if (resolveProviderCandidateUnlocked(*candidates, i, timeout_ms, sub_plan, xsink)) {
            return -1;
        }
        for (auto& attempt : sub_plan) {
            if (loggedin) {
                break;
            }
            if (runAuthAttemptUnlocked(attempt, timeout_ms, loggedin, xsink)) {
                return -1;
            }
        }
    }

    return 0;
}

int SSH2Client::prepareSessionUnlocked(int timeout_ms, ExceptionSink* xsink) {
    assert(!ssh_session);

    // create a session instance
    ssh_session = libssh2_session_init();
    if (!ssh_session) {
        disconnectUnlocked(true, timeout_ms); // clean up connection
        xsink && xsink->raiseException(SSH2_ERROR, "error in libssh2_session_init(): %s", strerror(errno));
        return -1;
    }

    // apply algorithm preferences before handshake
    for (std::map<int, std::string>::iterator i = method_prefs.begin(), e = method_prefs.end(); i != e; ++i) {
        int prc = libssh2_session_method_pref(ssh_session, i->first, i->second.c_str());
        if (prc) {
            printd(5, "SSH2Client::connect(): libssh2_session_method_pref(%d, '%s') returned %d\n", i->first,
                i->second.c_str(), prc);
        }
    }

    // apply banner before handshake
    if (!ssh_banner.empty()) {
        libssh2_session_banner_set(ssh_session, ssh_banner.c_str());
    }

    // make sure the connection is made with non-blocking I/O
    setBlockingUnlocked(false);

    return 0;
}

void SSH2Client::finishConnectUnlocked() {
#ifdef HAVE_LIBSSH2_KEEPALIVE_CONFIG
    // set keepalive
    if (keepalive_interval > 0) {
        libssh2_keepalive_config(ssh_session, 1, keepalive_interval);
    }
#endif
}

int SSH2Client::verifyHostKeyUnlocked(int timeout_ms, ExceptionSink* xsink, bool require_known) {
    known_host_key_matched = false;
    presented_host_key_fingerprint.clear();
    presented_host_key_type.clear();

    // an expected host key (module-ssh2 issue 135) is checked whether or not verification is enabled
    bool pinned = !expected_host_key_sha256.empty();

    size_t hostkey_len = 0;
    int hostkey_type = 0;
    const char* hostkey = libssh2_session_hostkey(ssh_session, &hostkey_len, &hostkey_type);
    if (!hostkey) {
        if (!verify_host_key && !pinned && host_key_pin.empty()) {
            // nothing to verify, and no key to report
            return 0;
        }
        disconnectUnlocked(true, timeout_ms);
        xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR", "could not retrieve server host key");
        return -1;
    }
    const char* type_name = ssh2_hostkey_type_name(hostkey_type);
    std::string digest = ssh2_host_key_sha256(ssh_session);

    // the expected key is checked first, so a key that is not the expected one is refused before the known_hosts
    // file or the host key store is read or written
    if (pinned && checkExpectedHostKeyUnlocked(digest, type_name, xsink)) {
        disconnectUnlocked(true, timeout_ms);
        return -1;
    }
    // the host key pin is one more check: a key that matches it must pass all the others as well
    if (!host_key_pin.empty() && checkHostKeyPinUnlocked(host_key_pin, digest, type_name, xsink)) {
        disconnectUnlocked(true, timeout_ms);
        return -1;
    }

#ifdef HAVE_LIBSSH2_KNOWNHOST_API
    // verify host key if enabled
    if (verify_host_key) {
        if (host_key_store) {
            ReferenceHolder<QoreObject> store(host_key_store->objectRefSelf(), xsink);
            if (verifyHostKeyWithStore(*store, hostkey, hostkey_len, hostkey_type, timeout_ms, xsink, require_known,
                    pinned)) {
                disconnectUnlocked(true, timeout_ms);
                return -1;
            }
        } else {
        LIBSSH2_KNOWNHOSTS* nh = libssh2_knownhost_init(ssh_session);
        if (!nh) {
            disconnectUnlocked(true, timeout_ms);
            xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR", "could not initialize known hosts context");
            return -1;
        }

        // with an expected host key, the policy for unknown keys does not apply, so persistent TOFU needs no file;
        // when the automatic ~/.ssh/known_hosts file was omitted because the client was created by sandboxed code,
        // SSH2_HOSTKEY_TOFU_SESSION is also refused until the caller configures a known_hosts file (or explicitly
        // disables it with setKnownHostsFile("")), a host key store, or an expected host key
        if (known_hosts_file.empty() && !pinned
                && (host_key_policy == SSH2_HOSTKEY_TOFU
                    || (host_key_policy == SSH2_HOSTKEY_TOFU_SESSION && auto_known_hosts_omitted))) {
            libssh2_knownhost_free(nh);
            disconnectUnlocked(true, timeout_ms);
            if (host_key_policy == SSH2_HOSTKEY_TOFU_SESSION) {
                xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR",
                    "host key verification is enabled with SSH2_HOSTKEY_TOFU_SESSION, but the default "
                    "~/.ssh/known_hosts file is not used for sandboxed clients; configure a known_hosts file with "
                    "setKnownHostsFile(), pass setKnownHostsFile(\"\") to explicitly allow session-only trust without "
                    "a file, configure a host key store or expected host key, or disable verification with "
                    "setVerifyHostKey(False)");
            } else {
                xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR",
                    "host key verification is enabled with persistent TOFU, but no known_hosts file "
                    "is configured; configure a known_hosts file with setKnownHostsFile(), use "
                    "SSH2_HOSTKEY_TOFU_SESSION with setKnownHostsFile(\"\") for explicit session-only trust, or "
                    "disable verification with setVerifyHostKey(False)");
            }
            return -1;
        }

        // Load the known_hosts file if one is configured. A non-existent file is normal for the
        // first connection under the SSH2_HOSTKEY_TOFU policy because it is created on first use,
        // but a file that exists and cannot be read or parsed must not be silently ignored.
        if (!known_hosts_file.empty()) {
            if (ssh2_check_fs_access(known_hosts_file.c_str(), QSEC_READ, "reading known_hosts file", xsink)) {
                libssh2_knownhost_free(nh);
                disconnectUnlocked(true, timeout_ms);
                return -1;
            }
            struct stat sb;
            if (!stat(known_hosts_file.c_str(), &sb)) {
                int read_rc = libssh2_knownhost_readfile(nh, known_hosts_file.c_str(),
                    LIBSSH2_KNOWNHOST_FILE_OPENSSH);
                if (read_rc < 0) {
                    libssh2_knownhost_free(nh);
                    disconnectUnlocked(true, timeout_ms);
                    xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR",
                        "the configured known_hosts file '%s' exists but could not be read or "
                        "parsed (libssh2 error code %d); refusing to connect to avoid bypassing "
                        "host key verification", known_hosts_file.c_str(), read_rc);
                    return -1;
                }
            } else if (errno != ENOENT) {
                // Only a genuine "file does not exist" (ENOENT) is the legitimate TOFU first-use
                // case. Any other stat() failure (EACCES on the file or a parent directory, ENOTDIR,
                // EIO, ...) means the file may exist but is inaccessible; continuing with an empty
                // known-hosts set would silently bypass host key verification.
                int stat_errno = errno;
                libssh2_knownhost_free(nh);
                disconnectUnlocked(true, timeout_ms);
                xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR",
                    "the configured known_hosts file '%s' could not be accessed (%s); refusing "
                    "to connect to avoid bypassing host key verification",
                    known_hosts_file.c_str(), strerror(stat_errno));
                return -1;
            }
        }

        // determine key type for check
        int kh_type = LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_RAW;
        switch (hostkey_type) {
            case LIBSSH2_HOSTKEY_TYPE_RSA:
                kh_type |= LIBSSH2_KNOWNHOST_KEY_SSHRSA;
                break;
            case LIBSSH2_HOSTKEY_TYPE_DSS:
                kh_type |= LIBSSH2_KNOWNHOST_KEY_SSHDSS;
                break;
#ifdef LIBSSH2_HOSTKEY_TYPE_ECDSA_256
            case LIBSSH2_HOSTKEY_TYPE_ECDSA_256:
                kh_type |= LIBSSH2_KNOWNHOST_KEY_ECDSA_256;
                break;
            case LIBSSH2_HOSTKEY_TYPE_ECDSA_384:
                kh_type |= LIBSSH2_KNOWNHOST_KEY_ECDSA_384;
                break;
            case LIBSSH2_HOSTKEY_TYPE_ECDSA_521:
                kh_type |= LIBSSH2_KNOWNHOST_KEY_ECDSA_521;
                break;
#endif
#ifdef LIBSSH2_HOSTKEY_TYPE_ED25519
            case LIBSSH2_HOSTKEY_TYPE_ED25519:
                kh_type |= LIBSSH2_KNOWNHOST_KEY_ED25519;
                break;
#endif
            default:
                kh_type |= LIBSSH2_KNOWNHOST_KEY_UNKNOWN;
                break;
        }

        int check = libssh2_knownhost_checkp(nh, sshhost.c_str(), sshport, hostkey, hostkey_len, kh_type, nullptr);

        if (check == LIBSSH2_KNOWNHOST_CHECK_MISMATCH) {
            libssh2_knownhost_free(nh);
            disconnectUnlocked(true, timeout_ms);
            raiseHostKeyMismatchUnlocked(xsink, "known-hosts", digest, type_name, new QoreStringNodeMaker(
                "host key for '%s:%d' does not match the key in the known hosts file '%s'; "
                "this could indicate a man-in-the-middle attack",
                sshhost.c_str(), sshport, known_hosts_file.c_str()));
            return -1;
        } else if (check == LIBSSH2_KNOWNHOST_CHECK_NOTFOUND) {
            if (pinned && !require_known) {
                // the key is the expected host key of this object (already checked): it is accepted for this
                // connection under every policy, as the expected key takes the place of the policy for unknown
                // keys, and it is not written to the known_hosts file (module-ssh2 issue 135)
                printd(5, "SSH2Client::connect(): host key for '%s:%d' accepted as the expected host key\n",
                    sshhost.c_str(), sshport);
            } else if (!require_known && (host_key_policy == SSH2_HOSTKEY_TOFU || host_key_policy == SSH2_HOSTKEY_TOFU_SESSION)) {
                // Trust On First Use: record the key in this known-hosts context. If a known_hosts
                // file is configured, persist it. SSH2_HOSTKEY_TOFU_SESSION also allows
                // session-only trust when no known_hosts file is configured.
                int add_rc = libssh2_knownhost_addc(nh, sshhost.c_str(), nullptr, hostkey,
                    hostkey_len, nullptr, 0, kh_type, nullptr);
                if (add_rc) {
                    libssh2_knownhost_free(nh);
                    disconnectUnlocked(true, timeout_ms);
                    xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR",
                        "trust-on-first-use: could not record the host key for '%s:%d' (libssh2 "
                        "error code %d)", sshhost.c_str(), sshport, add_rc);
                    return -1;
                }
                if (!known_hosts_file.empty()) {
                    // On a fresh account the parent directory (typically ~/.ssh) may not exist yet;
                    // create it (mode 0700) so the key can actually be written.
                    if (ssh2_check_fs_access(known_hosts_file.c_str(), QSEC_WRITE | QSEC_CREATE,
                                "writing known_hosts file", xsink)) {
                        libssh2_knownhost_free(nh);
                        disconnectUnlocked(true, timeout_ms);
                        return -1;
                    }
                    if (ensure_parent_dir(known_hosts_file.c_str(), xsink)) {
                        if (*xsink) {
                            libssh2_knownhost_free(nh);
                            disconnectUnlocked(true, timeout_ms);
                            return -1;
                        }
                        int dir_errno = errno;
                        libssh2_knownhost_free(nh);
                        disconnectUnlocked(true, timeout_ms);
                        xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR",
                            "trust-on-first-use: could not create the directory for the "
                            "known_hosts file '%s' (%s); refusing to connect because the "
                            "accepted host key could not be persisted, which would leave every "
                            "subsequent connection vulnerable to a man-in-the-middle attack",
                            known_hosts_file.c_str(), strerror(dir_errno));
                        return -1;
                    }
                    int write_rc = libssh2_knownhost_writefile(nh, known_hosts_file.c_str(),
                        LIBSSH2_KNOWNHOST_FILE_OPENSSH);
                    if (write_rc) {
                        libssh2_knownhost_free(nh);
                        disconnectUnlocked(true, timeout_ms);
                        xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR",
                            "trust-on-first-use: the host key for '%s:%d' was accepted but could "
                            "not be written to the known_hosts file '%s' (libssh2 error code "
                            "%d); refusing to connect because every subsequent connection would "
                            "again be a first-use and vulnerable to a man-in-the-middle attack",
                            sshhost.c_str(), sshport, known_hosts_file.c_str(), write_rc);
                        return -1;
                    }
                    printd(5, "SSH2Client::connect(): host key for '%s:%d' added to known hosts (TOFU)\n", sshhost.c_str(), sshport);
                } else {
                    printd(5, "SSH2Client::connect(): host key for '%s:%d' accepted for this connection only (TOFU)\n", sshhost.c_str(), sshport);
                }
            } else {
                // REJECT: raise exception
                libssh2_knownhost_free(nh);
                disconnectUnlocked(true, timeout_ms);
                xsink && xsink->raiseException("SSH2-HOSTKEY-UNKNOWN",
                    "host key for '%s:%d' is not in the known hosts file '%s'; "
                    "use addKnownHost(), setHostKeyPolicy(SSH2_HOSTKEY_TOFU) with a configured "
                    "known_hosts file, or setHostKeyPolicy(SSH2_HOSTKEY_TOFU_SESSION) for "
                    "session-only trust",
                    sshhost.c_str(), sshport, known_hosts_file.c_str());
                return -1;
            }
        } else if (check == LIBSSH2_KNOWNHOST_CHECK_FAILURE) {
            libssh2_knownhost_free(nh);
            disconnectUnlocked(true, timeout_ms);
            xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR", "internal error checking known hosts for '%s:%d'", sshhost.c_str(), sshport);
            return -1;
        }
        known_host_key_matched = check == LIBSSH2_KNOWNHOST_CHECK_MATCH;

        libssh2_knownhost_free(nh);
        }
    }
#else
    // this build of the ssh2 module was compiled against a libssh2 library without the
    // known-host API (added in libssh2 1.2), so host key verification cannot be performed at
    // all. verify_host_key now defaults to enabled, so silently connecting here would give a
    // false sense of security; fail closed instead. Verification can be explicitly disabled
    // (e.g. with setVerifyHostKey(False)) to connect against such a libssh2 build.
    if (verify_host_key) {
        disconnectUnlocked(true, timeout_ms);
        xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR",
            "host key verification is enabled but this build of the ssh2 module was compiled "
            "against a libssh2 library without the known-host API (libssh2 >= 1.2 is required "
            "for host key verification); refusing to connect unverified - rebuild the ssh2 "
            "module against a newer libssh2, or explicitly disable verification with "
            "setVerifyHostKey(False)");
        return -1;
    }
#endif

    // the key passed the host key checks: it is reported by getHostKeyInfo() and getHostKeyFingerprint()
    if (!digest.empty()) {
        presented_host_key_fingerprint = ssh2_sha256_fingerprint(digest);
        presented_host_key_type = type_name;
    }
    return 0;
}

//! returns the raw SHA256 digest as lowercase hex
static std::string ssh2_sha256_hex(const std::string& digest) {
    static const char digits[] = "0123456789abcdef";
    std::string rv;
    rv.reserve(digest.size() * 2);
    for (unsigned char c : digest) {
        rv += digits[c >> 4];
        rv += digits[c & 0xf];
    }
    return rv;
}

int SSH2Client::checkHostKeyPinUnlocked(const std::string& pin, const std::string& digest, const char* type_name,
        ExceptionSink* xsink) const {
    if (digest.size() != SSH2_SHA256_DIGEST_LEN) {
        // never skip the check: without the digest of the server's key it cannot match
        xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR", "a host key pin is set for '%s:%d', but the SHA256 "
            "digest of the server's host key could not be computed; refusing to connect", sshhost.c_str(), sshport);
        return -1;
    }
    std::string key = ssh2_sha256_hex(digest);
    assert(pin.size() == key.size());
    if (!CRYPTO_memcmp(key.data(), pin.data(), key.size())) {
        return 0;
    }
    xsink && xsink->raiseException("SFTP-EXCHANGE-UNSUPPORTED", "the host key of '%s:%d' (%s, SHA-256 %s) does not "
        "match the host key pin (%s)", sshhost.c_str(), sshport, type_name, key.c_str(), pin.c_str());
    return -1;
}

int SSH2Client::checkExpectedHostKeyUnlocked(const std::string& digest, const char* type_name,
        ExceptionSink* xsink) const {
    assert(expected_host_key_sha256.size() == SSH2_SHA256_DIGEST_LEN);
    if (digest.size() != SSH2_SHA256_DIGEST_LEN) {
        // never skip the check: without the digest of the server's key it cannot be the expected one
        xsink && xsink->raiseException("SSH2-HOSTKEY-ERROR", "an expected host key is set for '%s:%d', but the "
            "SHA256 digest of the server's host key could not be computed; refusing to connect",
            sshhost.c_str(), sshport);
        return -1;
    }
    // the digests are compared in constant time, and both checks are always made
    bool digest_ok = !CRYPTO_memcmp(digest.data(), expected_host_key_sha256.data(), SSH2_SHA256_DIGEST_LEN);
    bool type_ok = expected_host_key_type.empty() || expected_host_key_type == type_name;
    if (digest_ok && type_ok) {
        return 0;
    }
    raiseHostKeyMismatchUnlocked(xsink, "expected-host-key", digest, type_name, new QoreStringNodeMaker(
        "host key for '%s:%d' (%s %s) is not the expected host key (%s%s%s); this could indicate a "
        "man-in-the-middle attack", sshhost.c_str(), sshport, type_name, ssh2_sha256_fingerprint(digest).c_str(),
        expected_host_key_type.c_str(), expected_host_key_type.empty() ? "" : " ",
        ssh2_sha256_fingerprint(expected_host_key_sha256).c_str()));
    return -1;
}

void SSH2Client::raiseHostKeyMismatchUnlocked(ExceptionSink* xsink, const char* source, const std::string& digest,
        const char* type_name, QoreStringNode* desc) const {
    SimpleRefHolder<QoreStringNode> desc_holder(desc);
    if (!xsink) {
        return;
    }
    ExceptionSink hxsink;
    ReferenceHolder<QoreHashNode> info(new QoreHashNode(hashdeclSsh2HostKeyMismatchInfo, &hxsink), &hxsink);
    info->setKeyValue("host", new QoreStringNode(sshhost), &hxsink);
    info->setKeyValue("port", (int64)sshport, &hxsink);
    info->setKeyValue("source", new QoreStringNode(source), &hxsink);
    info->setKeyValue("key_type", new QoreStringNode(type_name), &hxsink);
    if (!digest.empty()) {
        info->setKeyValue("fingerprint", new QoreStringNode(ssh2_sha256_fingerprint(digest)), &hxsink);
    }
    if (!expected_host_key_sha256.empty()) {
        info->setKeyValue("expected_fingerprint",
            new QoreStringNode(ssh2_sha256_fingerprint(expected_host_key_sha256)), &hxsink);
        if (!expected_host_key_type.empty()) {
            info->setKeyValue("expected_key_type", new QoreStringNode(expected_host_key_type), &hxsink);
        }
    }
    if (hxsink) {
        // the info hash could not be built: the exception is raised without it
        hxsink.clear();
        xsink->raiseException(new QoreStringNode("SSH2-HOSTKEY-MISMATCH"), desc_holder.release());
        return;
    }
    xsink->raiseException(new QoreStringNode("SSH2-HOSTKEY-MISMATCH"), desc_holder.release(), info.release());
}

int SSH2Client::setExpectedHostKey(const QoreString* expected, ExceptionSink* xsink) {
    std::string digest, type;
    if (expected) {
#ifndef LIBSSH2_HOSTKEY_HASH_SHA256
        xsink->raiseException("MISSING-FEATURE-ERROR", "an expected host key cannot be set: the ssh2 module was "
            "compiled with a version of libssh2 that cannot compute SHA256 host key fingerprints");
        return -1;
#else
        TempEncodingHelper str(expected, QCS_UTF8, xsink);
        if (!str) {
            return -1;
        }
        if (ssh2_parse_expected_host_key(str->c_str(), str->size(), digest, type, xsink)) {
            return -1;
        }
#endif
    }
    AutoLocker al(m);
    if (sshSessionActiveUnlocked()) {
        xsink->raiseException(SSH2_CONNECTED,
            "usage of SSH2Base::setExpectedHostKey() is not allowed when connected or connecting");
        return -1;
    }
    expected_host_key_sha256 = digest;
    expected_host_key_type = type;
    return 0;
}

QoreStringNode* SSH2Client::getExpectedHostKey() const {
    AutoLocker al(m);
    if (expected_host_key_sha256.empty()) {
        return nullptr;
    }
    QoreStringNode* rv = new QoreStringNode(expected_host_key_type);
    if (!expected_host_key_type.empty()) {
        rv->concat(' ');
    }
    rv->concat(ssh2_sha256_fingerprint(expected_host_key_sha256));
    return rv;
}

int SSH2Client::setHostKeyPin(const QoreString* pin, ExceptionSink* xsink) {
    std::string value;
    if (pin) {
#ifndef LIBSSH2_HOSTKEY_HASH_SHA256
        xsink->raiseException("MISSING-FEATURE-ERROR", "a host key pin cannot be set: the ssh2 module was compiled "
            "with a version of libssh2 that cannot compute SHA256 host key fingerprints");
        return -1;
#else
        TempEncodingHelper str(pin, QCS_UTF8, xsink);
        if (!str) {
            return -1;
        }
        value.assign(str->c_str(), str->size());
        if (value.size() != SSH2_SHA256_DIGEST_LEN * 2
                || value.find_first_not_of("0123456789abcdef") != value.npos) {
            xsink->raiseException("SSH2-HOSTKEY-FINGERPRINT-ERROR", "invalid host key pin: expecting the SHA-256 "
                "digest of the host key as %d lowercase hexadecimal digits", (int)SSH2_SHA256_DIGEST_LEN * 2);
            return -1;
        }
#endif
    }
    AutoLocker al(m);
    if (sshSessionActiveUnlocked()) {
        if (value.empty() || !ssh_session || connect_in_progress || poll_op_in_progress) {
            xsink->raiseException(SSH2_CONNECTED, "%s is not allowed when %s", value.empty()
                ? "clearing the host key pin" : "setting the host key pin", value.empty()
                ? "connected or connecting" : "connecting or while a poll operation is in progress");
            return -1;
        }
        // the key of the connection that is already there is checked now, as it will not be checked again
        int type = 0;
        size_t len = 0;
        libssh2_session_hostkey(ssh_session, &len, &type);
        if (checkHostKeyPinUnlocked(value, ssh2_host_key_sha256(ssh_session), ssh2_hostkey_type_name(type), xsink)) {
            return -1;
        }
    }
    host_key_pin = value;
    return 0;
}

QoreStringNode* SSH2Client::getHostKeyPin() const {
    AutoLocker al(m);
    return host_key_pin.empty() ? nullptr : new QoreStringNode(host_key_pin);
}

QoreHashNode* SSH2Client::getHostKeyInfo(ExceptionSink* xsink) const {
    AutoLocker al(m);
    if (presented_host_key_fingerprint.empty()) {
        return nullptr;
    }
    ReferenceHolder<QoreHashNode> rv(new QoreHashNode(hashdeclSsh2HostKeyFingerprintInfo, xsink), xsink);
    rv->setKeyValue("fingerprint", new QoreStringNode(presented_host_key_fingerprint), xsink);
    rv->setKeyValue("key_type", new QoreStringNode(presented_host_key_type), xsink);
    if (*xsink) {
        return nullptr;
    }
    return rv.release();
}

QoreStringNode* SSH2Client::getHostKeyFingerprint() const {
    AutoLocker al(m);
    return presented_host_key_fingerprint.empty() ? nullptr : new QoreStringNode(presented_host_key_fingerprint);
}

int SSH2Client::checkConnectPreconditionsUnlocked(int timeout_ms, ExceptionSink* xsink) {
    // a new connection attempt starts here in the blocking and the non-blocking paths: the host key of the last
    // connection is not reported for it, also if it fails before its host key is checked
    presented_host_key_fingerprint.clear();
    presented_host_key_type.clear();

    // check for interrupt before connect
    if (qore_check_cancel(xsink)) {
        return -1;
    }

    // sanity check of data
    if (sshuser.empty()) {
        xsink && xsink->raiseException(SSH2CLIENT_CONNECT_ERROR, process_login ? "ssh user must not be NOTHING"
            : "ssh user must not be NOTHING: no user name was given, and the name of the user running the process is "
            "not used; add a user name and a password or a key file (for a connection, the user name and the password "
            "in the URL, as in \"sftp://user:password@host\", or the \"keyfile\" option)");
        return -1;
    }

    // force disconnect session if already connected
    if (ssh_session) {
        disconnectUnlocked(true, timeout_ms);
    }

    return 0;
}

/**
 * connect()
 * returns:
 * 0    ok
 * -1   error (exception raised in xsink if not null)
 */
int SSH2Client::sshConnectUnlocked(int timeout_ms, ExceptionSink* xsink, const std::function<bool()>& check_peer,
        bool require_known) {
    // check for host connectivity
    // getaddrinfo(3)
    // see Socket class
    // create socket
    // init session
    // set to blocking
    // startup session with socket

    QORE_TRACE("SSH2Client::connect()");

    printd(1, "SSH2Client::connect(%s:%d, %dms)\n", sshhost.c_str(), sshport, timeout_ms);

    if (checkPollOpUnlocked("SSH2Base::connect", xsink)) {
        return -1;
    }

    if (checkConnectPreconditionsUnlocked(timeout_ms, xsink)) {
        return -1;
    }

    if (socket.connectINET(sshhost.c_str(), sshport, timeout_ms, xsink)) {
        return -1;
    }

    // libssh2 uses the descriptor number itself: keep it open while the session can use it
    if (holdSessionDescriptorUnlocked("SSH2Client::connect", xsink)) {
        disconnectUnlocked(true, timeout_ms);
        return -1;
    }

    if (prepareSessionUnlocked(timeout_ms, xsink)) {
        return -1;
    }

    // ... start it up. This will trade welcome banners, exchange keys,
    // and setup crypto, compression, and MAC layers
    int rc;
    while ((rc = startupUnlocked()) == LIBSSH2_ERROR_EAGAIN) {
        if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, SSH2_ERROR, "SSH2Client::connect", timeout_ms)) {
            disconnectUnlocked(true, timeout_ms); // clean up connection
            return -1;
        }
    }

    if (rc) {
        disconnectUnlocked(true, timeout_ms); // clean up connection
        xsink && xsink->raiseException(SSH2_ERROR, "failure establishing SSH session: %d", rc);
        return -1;
    }

    // A qualified exchange checks its agreed listener and optional pin before sending credentials or enrolling a key.
    if (check_peer && !check_peer()) {
        disconnectUnlocked(true, timeout_ms);
        return -1;
    }

    // verify the server's host key according to the configured policy
    if (verifyHostKeyUnlocked(timeout_ms, xsink, require_known)) {
        return -1;
    }

    // check what types are available for authentication
    char* userauthlist;
    while (true) {
        userauthlist = libssh2_userauth_list(ssh_session, sshuser.c_str(), sshuser.size());
        if (!userauthlist && libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_EAGAIN) {
            if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, SSH2_ERROR, "SSH2Client::connect", timeout_ms)) {
                disconnectUnlocked(true, timeout_ms); // clean up connection
                return -1;
            }
            continue;
        }
        break;
    }

    assert(!sshauthenticatedwith);

    printd(5, "userauthlist: %s\n", userauthlist ? userauthlist : "n/a");

    // build the ordered list of authentication attempts to make and execute it
    ssh2_auth_plan_t plan;
    buildAuthPlanUnlocked(userauthlist, plan);

    bool loggedin = false; // tells us if we are logged in (or at least think so)
    for (auto& attempt : plan) {
        if (loggedin) {
            break;
        }
        if (runAuthAttemptUnlocked(attempt, timeout_ms, loggedin, xsink)) {
            return -1;
        }
    }

    // could we auth?
    if (!loggedin) {
        disconnectUnlocked(true, timeout_ms); // clean up connection
        raiseAuthErrorUnlocked(xsink);
        return -1;
    }

    setBlockingUnlocked(true);
    finishConnectUnlocked();

    return 0;
}

int method_type_from_string(const char* method_type, ExceptionSink* xsink) {
    if (!strcasecmp(method_type, "KEX")) {
        return LIBSSH2_METHOD_KEX;
    } else if (!strcasecmp(method_type, "HOSTKEY")) {
        return LIBSSH2_METHOD_HOSTKEY;
    } else if (!strcasecmp(method_type, "CRYPT_CS")) {
        return LIBSSH2_METHOD_CRYPT_CS;
    } else if (!strcasecmp(method_type, "CRYPT_SC")) {
        return LIBSSH2_METHOD_CRYPT_SC;
    } else if (!strcasecmp(method_type, "MAC_CS")) {
        return LIBSSH2_METHOD_MAC_CS;
    } else if (!strcasecmp(method_type, "MAC_SC")) {
        return LIBSSH2_METHOD_MAC_SC;
    } else if (!strcasecmp(method_type, "COMP_CS")) {
        return LIBSSH2_METHOD_COMP_CS;
    } else if (!strcasecmp(method_type, "COMP_SC")) {
        return LIBSSH2_METHOD_COMP_SC;
    }
    xsink->raiseException("SSH2-METHOD-ERROR", "invalid method type '%s'; expected one of: KEX, HOSTKEY, CRYPT_CS, CRYPT_SC, MAC_CS, MAC_SC, COMP_CS, COMP_SC", method_type);
    return -1;
}

int SSH2Client::setMethodPreference(int method_type, const char* prefs, ExceptionSink* xsink) {
    AutoLocker al(m);
    if (sshSessionActiveUnlocked()) {
        xsink->raiseException(SSH2_CONNECTED,
            "usage of SSH2Base::setMethodPreference() is not allowed when connected or connecting");
        return -1;
    }
    method_prefs[method_type] = prefs;
    return 0;
}

QoreListNode* SSH2Client::getSupportedAlgorithms(int method_type, ExceptionSink* xsink) {
#ifdef HAVE_LIBSSH2_SUPPORTED_ALGS
    AutoLocker al(m);

    // we need a session to query supported algs; create a temporary one if not connected
    LIBSSH2_SESSION* session = sshConnectedUnlocked() ? ssh_session : nullptr;
    bool temp_session = false;
    if (!session) {
        session = libssh2_session_init();
        if (!session) {
            xsink->raiseException(SSH2_ERROR, "could not create temporary session for algorithm query");
            return nullptr;
        }
        temp_session = true;
    }

    const char** algs = nullptr;
    int rc = libssh2_session_supported_algs(session, method_type, &algs);

    if (rc <= 0) {
        if (temp_session) {
            libssh2_session_free(session);
        }
        xsink->raiseException(SSH2_ERROR, "could not get supported algorithms for method type %d", method_type);
        return nullptr;
    }

    // copy the algorithm names before freeing the session/algs
    ReferenceHolder<QoreListNode> ret(new QoreListNode(stringTypeInfo), xsink);
    for (int i = 0; i < rc; i++) {
        ret->push(new QoreStringNode(algs[i]), xsink);
    }

    // free algs before freeing the session that allocated them
    libssh2_free(session, algs);

    if (temp_session) {
        libssh2_session_free(session);
    }

    return ret.release();
#else
    xsink->raiseException("MISSING-FEATURE-ERROR", "the getSupportedAlgorithms() method is not available; the ssh2 module was compiled with a version of libssh2 that does not support this operation");
    return nullptr;
#endif
}

int SSH2Client::setBanner(const char* banner, ExceptionSink* xsink) {
    AutoLocker al(m);
    if (sshSessionActiveUnlocked()) {
        xsink->raiseException(SSH2_CONNECTED,
            "usage of SSH2Base::setBanner() is not allowed when connected or connecting");
        return -1;
    }
    ssh_banner = banner ? banner : "";
    return 0;
}

QoreStringNode* SSH2Client::getBannerLocked(ExceptionSink* xsink) {
    AutoLocker al(m);
    if (!sshConnectedUnlocked()) {
        // return the stored banner if not connected
        return ssh_banner.empty() ? nullptr : new QoreStringNode(ssh_banner);
    }
    // when connected, get the server's banner
    const char* banner = libssh2_session_banner_get(ssh_session);
    return banner ? new QoreStringNode(banner) : nullptr;
}

int SSH2Client::setTraceLevelLocked(int bitmask, ExceptionSink* xsink) {
#ifdef HAVE_LIBSSH2_TRACE
    AutoLocker al(m);
    if (!sshConnectedUnlocked()) {
        xsink->raiseException(SSH2CLIENT_NOT_CONNECTED, "cannot call SSH2Base::setTraceLevel() while client is not connected");
        return -1;
    }
    libssh2_trace(ssh_session, bitmask);
    return 0;
#else
    xsink->raiseException("MISSING-FEATURE-ERROR", "the setTraceLevel() method is not available; the ssh2 module was compiled with a version of libssh2 that does not support this operation");
    return -1;
#endif
}

QoreHashNode* SSH2Client::getHostKeyLocked(ExceptionSink* xsink) {
    AutoLocker al(m);

    if (!sshConnectedUnlocked()) {
        xsink->raiseException(SSH2CLIENT_NOT_CONNECTED, "cannot call SSH2Base::getHostKey() while client is not connected");
        return nullptr;
    }

    size_t len;
    int type;
    const char* hostkey = libssh2_session_hostkey(ssh_session, &len, &type);
    if (!hostkey) {
        xsink->raiseException("SSH2-HOSTKEY-ERROR", "could not retrieve server host key");
        return nullptr;
    }

    ReferenceHolder<QoreHashNode> ret(new QoreHashNode(hashdeclSsh2HostKeyInfo, xsink), xsink);

    // MD5 fingerprint
    const char* md5 = libssh2_hostkey_hash(ssh_session, LIBSSH2_HOSTKEY_HASH_MD5);
    if (md5) {
        QoreStringNode* fpstr = new QoreStringNode;
        fpstr->sprintf("%02X", (unsigned char)md5[0]);
        for (int i = 1; i < 16; i++) {
            fpstr->sprintf(":%02X", (unsigned char)md5[i]);
        }
        ret->setKeyValue("hash_md5", fpstr, xsink);
    }

    // SHA1 fingerprint
    const char* sha1 = libssh2_hostkey_hash(ssh_session, LIBSSH2_HOSTKEY_HASH_SHA1);
    if (sha1) {
        QoreStringNode* fpstr = new QoreStringNode;
        fpstr->sprintf("%02X", (unsigned char)sha1[0]);
        for (int i = 1; i < 20; i++) {
            fpstr->sprintf(":%02X", (unsigned char)sha1[i]);
        }
        ret->setKeyValue("hash_sha1", fpstr, xsink);
    }

    // SHA256 fingerprint
#ifdef LIBSSH2_HOSTKEY_HASH_SHA256
    const char* sha256 = libssh2_hostkey_hash(ssh_session, LIBSSH2_HOSTKEY_HASH_SHA256);
    if (sha256) {
        QoreStringNode* fpstr = new QoreStringNode;
        fpstr->sprintf("%02X", (unsigned char)sha256[0]);
        for (int i = 1; i < 32; i++) {
            fpstr->sprintf(":%02X", (unsigned char)sha256[i]);
        }
        ret->setKeyValue("hash_sha256", fpstr, xsink);
    }
#endif

    // key type
    const char* type_str;
    switch (type) {
        case LIBSSH2_HOSTKEY_TYPE_RSA: type_str = "ssh-rsa"; break;
        case LIBSSH2_HOSTKEY_TYPE_DSS: type_str = "ssh-dss"; break;
#ifdef LIBSSH2_HOSTKEY_TYPE_ECDSA_256
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_256: type_str = "ecdsa-sha2-nistp256"; break;
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_384: type_str = "ecdsa-sha2-nistp384"; break;
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_521: type_str = "ecdsa-sha2-nistp521"; break;
#endif
#ifdef LIBSSH2_HOSTKEY_TYPE_ED25519
        case LIBSSH2_HOSTKEY_TYPE_ED25519: type_str = "ssh-ed25519"; break;
#endif
        default: type_str = "unknown"; break;
    }
    ret->setKeyValue("key_type", new QoreStringNode(type_str), xsink);

    // raw key data
    SimpleRefHolder<BinaryNode> key_data(new BinaryNode);
    key_data->append(hostkey, len);
    ret->setKeyValue("key_data", key_data.release(), xsink);

    return ret.release();
}

#ifdef HAVE_LIBSSH2_KNOWNHOST_API
int SSH2Client::addKnownHostLocked(const char* host, int port, ExceptionSink* xsink) {
    AutoLocker al(m);

    if (!sshConnectedUnlocked()) {
        xsink->raiseException(SSH2CLIENT_NOT_CONNECTED, "cannot call SSH2Base::addKnownHost() while client is not connected");
        return -1;
    }

    if (known_hosts_file.empty()) {
        xsink->raiseException("SSH2-HOSTKEY-ERROR", "no known hosts file configured; call setKnownHostsFile() first");
        return -1;
    }

    size_t hostkey_len;
    int hostkey_type;
    const char* hostkey = libssh2_session_hostkey(ssh_session, &hostkey_len, &hostkey_type);
    if (!hostkey) {
        xsink->raiseException("SSH2-HOSTKEY-ERROR", "could not retrieve server host key");
        return -1;
    }

    LIBSSH2_KNOWNHOSTS* nh = libssh2_knownhost_init(ssh_session);
    if (!nh) {
        xsink->raiseException("SSH2-HOSTKEY-ERROR", "could not initialize known hosts context");
        return -1;
    }

    // load the existing known hosts file if present; if it exists but cannot be read or parsed,
    // fail rather than silently overwriting it (which would discard or mask existing entries)
    {
        if (ssh2_check_fs_access(known_hosts_file.c_str(), QSEC_READ, "reading known_hosts file", xsink)) {
            libssh2_knownhost_free(nh);
            return -1;
        }
        struct stat sb;
        if (!stat(known_hosts_file.c_str(), &sb)) {
            int read_rc = libssh2_knownhost_readfile(nh, known_hosts_file.c_str(),
                LIBSSH2_KNOWNHOST_FILE_OPENSSH);
            if (read_rc < 0) {
                libssh2_knownhost_free(nh);
                xsink->raiseException("SSH2-HOSTKEY-ERROR",
                    "the known_hosts file '%s' exists but could not be read or parsed (libssh2 "
                    "error code %d)", known_hosts_file.c_str(), read_rc);
                return -1;
            }
        } else if (errno != ENOENT) {
            // only ENOENT (the file does not yet exist) is a legitimate "create on first add"
            // case; any other stat() failure means the file may exist but is inaccessible -
            // proceeding would silently overwrite it (discarding or masking existing entries),
            // so fail instead
            int stat_errno = errno;
            libssh2_knownhost_free(nh);
            xsink->raiseException("SSH2-HOSTKEY-ERROR",
                "the known_hosts file '%s' could not be accessed (%s); refusing to overwrite it",
                known_hosts_file.c_str(), strerror(stat_errno));
            return -1;
        }
    }

    // determine key type
    int kh_type = LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_RAW;
    switch (hostkey_type) {
        case LIBSSH2_HOSTKEY_TYPE_RSA:
            kh_type |= LIBSSH2_KNOWNHOST_KEY_SSHRSA;
            break;
        case LIBSSH2_HOSTKEY_TYPE_DSS:
            kh_type |= LIBSSH2_KNOWNHOST_KEY_SSHDSS;
            break;
#ifdef LIBSSH2_HOSTKEY_TYPE_ECDSA_256
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_256:
            kh_type |= LIBSSH2_KNOWNHOST_KEY_ECDSA_256;
            break;
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_384:
            kh_type |= LIBSSH2_KNOWNHOST_KEY_ECDSA_384;
            break;
        case LIBSSH2_HOSTKEY_TYPE_ECDSA_521:
            kh_type |= LIBSSH2_KNOWNHOST_KEY_ECDSA_521;
            break;
#endif
#ifdef LIBSSH2_HOSTKEY_TYPE_ED25519
        case LIBSSH2_HOSTKEY_TYPE_ED25519:
            kh_type |= LIBSSH2_KNOWNHOST_KEY_ED25519;
            break;
#endif
        default:
            kh_type |= LIBSSH2_KNOWNHOST_KEY_UNKNOWN;
            break;
    }

    const char* use_host = host ? host : sshhost.c_str();
    int use_port = port > 0 ? port : (int)sshport;

    int rc = libssh2_knownhost_addc(nh, use_host, nullptr, hostkey, hostkey_len, nullptr, 0, kh_type, nullptr);
    if (rc) {
        libssh2_knownhost_free(nh);
        xsink->raiseException("SSH2-HOSTKEY-ERROR", "could not add host key for '%s:%d'", use_host, use_port);
        return -1;
    }

    if (ssh2_check_fs_access(known_hosts_file.c_str(), QSEC_WRITE | QSEC_CREATE, "writing known_hosts file",
            xsink)) {
        libssh2_knownhost_free(nh);
        return -1;
    }
    if (ensure_parent_dir(known_hosts_file.c_str(), xsink)) {
        libssh2_knownhost_free(nh);
        if (*xsink) {
            return -1;
        }
        xsink->raiseErrnoException("SSH2-HOSTKEY-ERROR", errno,
            "could not create parent directory for known hosts file '%s'", known_hosts_file.c_str());
        return -1;
    }

    rc = libssh2_knownhost_writefile(nh, known_hosts_file.c_str(), LIBSSH2_KNOWNHOST_FILE_OPENSSH);
    libssh2_knownhost_free(nh);

    if (rc) {
        xsink->raiseException("SSH2-HOSTKEY-ERROR", "could not write known hosts file '%s'", known_hosts_file.c_str());
        return -1;
    }

    return 0;
}
#endif

int SSH2Client::sshConnect(int timeout_ms, ExceptionSink *xsink = 0) {
    AutoLocker al(m);
    if (connect_in_progress) {
        xsink && xsink->raiseException("SSH2-CONNECT-IN-PROGRESS",
            "SSH2Base::connect() is already in progress");
        return -1;
    }
    ConnectInProgressHelper ciph(*this);

    return sshConnectUnlocked(timeout_ms, xsink);
}

QoreHashNode *SSH2Client::sshInfo(const TypedHashDecl* hashdecl, ExceptionSink* xsink) {
    AutoLocker al(m);

    return sshInfoIntern(hashdecl, xsink);
}

QoreHashNode *SSH2Client::sshInfoIntern(const TypedHashDecl* hashdecl, ExceptionSink* xsink) {
    ReferenceHolder<QoreHashNode> ret(new QoreHashNode(hashdecl, xsink), xsink);
    ret->setKeyValue("ssh2host", new QoreStringNode(getHost()), xsink);
    ret->setKeyValue("ssh2port", getPort(), xsink);
    ret->setKeyValue("ssh2user", new QoreStringNode(getUser()), xsink);
    ret->setKeyValue("keyfile_priv", new QoreStringNode(getKeyPriv()), xsink);
    ret->setKeyValue("keyfile_pub", new QoreStringNode(getKeyPub()), xsink);
    ret->setKeyValue("fingerprint", fingerprintUnlocked(), xsink);
    const char* str = getAuthenticatedWith();
    ret->setKeyValue("authenticated", str ? QoreValue(new QoreStringNode(str)) : QoreValue(), xsink);
    ret->setKeyValue("connected", (bool)sshConnectedUnlocked(), xsink);

    if (sshConnectedUnlocked()) {
        const char* meth;
        ReferenceHolder<QoreHashNode> methods(new QoreHashNode(stringTypeInfo), xsink);
#ifdef LIBSSH2_METHOD_KEX
        meth = libssh2_session_methods(ssh_session, LIBSSH2_METHOD_KEX);
        if (meth)
            methods->setKeyValue("KEX", new QoreStringNode(meth), xsink);
#endif
#ifdef LIBSSH2_METHOD_HOSTKEY
        meth = libssh2_session_methods(ssh_session, LIBSSH2_METHOD_HOSTKEY);
        if (meth)
            methods->setKeyValue("HOSTKEY", new QoreStringNode(meth), xsink);
#endif
#ifdef LIBSSH2_METHOD_CRYPT_CS
        meth = libssh2_session_methods(ssh_session, LIBSSH2_METHOD_CRYPT_CS);
        if (meth)
            methods->setKeyValue("CRYPT_CS", new QoreStringNode(meth), xsink);
#endif
#ifdef LIBSSH2_METHOD_CRYPT_SC
        meth = libssh2_session_methods(ssh_session, LIBSSH2_METHOD_CRYPT_SC);
        if (meth)
            methods->setKeyValue("CRYPT_SC", new QoreStringNode(meth), xsink);
#endif
#ifdef LIBSSH2_METHOD_MAC_CS
        meth = libssh2_session_methods(ssh_session, LIBSSH2_METHOD_MAC_CS);
        if (meth)
            methods->setKeyValue("MAC_CS", new QoreStringNode(meth), xsink);
#endif
#ifdef LIBSSH2_METHOD_MAC_SC
        meth = libssh2_session_methods(ssh_session, LIBSSH2_METHOD_MAC_SC);
        if (meth)
            methods->setKeyValue("MAC_SC", new QoreStringNode(meth), xsink);
#endif
#ifdef LIBSSH2_METHOD_COMP_CS
        meth = libssh2_session_methods(ssh_session, LIBSSH2_METHOD_COMP_CS);
        if (meth)
            methods->setKeyValue("COMP_CS", new QoreStringNode(meth), xsink);
#endif
#ifdef LIBSSH2_METHOD_COMP_SC
        meth = libssh2_session_methods(ssh_session, LIBSSH2_METHOD_COMP_SC);
        if (meth)
            methods->setKeyValue("COMP_SC", new QoreStringNode(meth), xsink);
#endif
#ifdef LIBSSH2_METHOD_LANG_CS
        meth = libssh2_session_methods(ssh_session, LIBSSH2_METHOD_LANG_CS);
        if (meth)
            methods->setKeyValue("LANG_CS", new QoreStringNode(meth), xsink);
#endif
#ifdef LIBSSH2_METHOD_LANG_SC
        meth = libssh2_session_methods(ssh_session, LIBSSH2_METHOD_LANG_SC);
        if (meth)
            methods->setKeyValue("LANG_SC", new QoreStringNode(meth), xsink);
#endif
        ret->setKeyValue("methods", methods.release(), xsink);
    }

    return ret.release();
}

QoreObject *SSH2Client::openSessionChannel(ExceptionSink *xsink, int timeout_ms) {
    static const char *SSH2CLIENT_OPENSESSIONCHANNEL_ERROR = "SSH2CLIENT-OPENSESSIONCHANNEL-ERROR";

    AutoLocker al(m);

    if (!sshConnectedUnlocked()) {
        xsink->raiseException(SSH2CLIENT_NOT_CONNECTED, "cannot call SSH2Client::openSessionChannel() while client is not connected");
        return nullptr;
    }

    BlockingHelper bh(this);

    LIBSSH2_CHANNEL *channel;
    while (true) {
        channel = libssh2_channel_open_session(ssh_session);
        //printd(5, "SSH2Client::openSessionChannel(timeout_ms = %d) channel=%p rc=%d\n", timeout_ms, channel, libssh2_session_last_errno(ssh_session));
        if (!channel) {
            if (libssh2_session_last_error(ssh_session, 0, 0, 0) == LIBSSH2_ERROR_EAGAIN) {
                if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, SSH2CLIENT_OPENSESSIONCHANNEL_ERROR, "SSH2Client::openSessionChannel", timeout_ms))
                    return nullptr;
                continue;
            }
            doSessionErrUnlocked(xsink);
            return nullptr;
        }
        break;
    }

    return registerChannelUnlocked(channel);
}

QoreObject *SSH2Client::openDirectTcpipChannel(ExceptionSink *xsink, const char *host, int port, const char *shost, int sport, int timeout_ms) {
    static const char *SSH2CLIENT_OPENDIRECTTCPIPCHANNEL_ERROR = "SSH2CLIENT-OPENDIRECTTCPIPCHANNEL-ERROR";

    // checked before the lock is taken, as the host name may be resolved
    std::vector<std::string> addrs;
    if (ssh2_check_tunnel_destination(host, port, addrs, xsink)) {
        return nullptr;
    }

    AutoLocker al(m);

    if (!sshConnectedUnlocked()) {
        xsink->raiseException(SSH2CLIENT_NOT_CONNECTED, "cannot call SSH2Client::openDirectTcpipChannel() while client is not connected");
        return nullptr;
    }

    BlockingHelper bh(this);

    // the server tries the addresses of a name one after the other; so does this loop with the checked addresses
    size_t next_addr = 0;
    if (!addrs.empty()) {
        host = addrs[next_addr++].c_str();
    }

    LIBSSH2_CHANNEL *channel;
    while (true) {
        channel = libssh2_channel_direct_tcpip_ex(ssh_session, host, port, shost, sport);
        if (!channel) {
            if (libssh2_session_last_error(ssh_session, 0, 0, 0) == LIBSSH2_ERROR_EAGAIN) {
                if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, SSH2CLIENT_OPENDIRECTTCPIPCHANNEL_ERROR, "SSH2Client::openDirectTcpipChannel", timeout_ms))
                    return nullptr;
                continue;
            }
            if (next_addr < addrs.size()
                    && libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_CHANNEL_FAILURE) {
                host = addrs[next_addr++].c_str();
                continue;
            }
            doSessionErrUnlocked(xsink);
            return nullptr;
        }
        break;
    }

    return registerChannelUnlocked(channel);
}

#ifdef HAVE_LIBSSH2_FORWARD_LISTEN
QoreObject* SSH2Client::forwardListen(ExceptionSink* xsink, const char* host, int port, int queue_maxsize, int timeout_ms) {
    static const char* SSH2CLIENT_FORWARDLISTEN_ERROR = "SSH2CLIENT-FORWARDLISTEN-ERROR";

    AutoLocker al(m);

    if (!sshConnectedUnlocked()) {
        xsink->raiseException(SSH2CLIENT_NOT_CONNECTED, "cannot call SSH2Client::forwardListen() while client is not connected");
        return nullptr;
    }

    BlockingHelper bh(this);

    int bound_port = 0;
    LIBSSH2_LISTENER* listener;
    while (true) {
        listener = libssh2_channel_forward_listen_ex(ssh_session, host, port, &bound_port, queue_maxsize);
        if (!listener) {
            if (libssh2_session_last_error(ssh_session, 0, 0, 0) == LIBSSH2_ERROR_EAGAIN) {
                if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, SSH2CLIENT_FORWARDLISTEN_ERROR, "SSH2Client::forwardListen", timeout_ms)) {
                    return nullptr;
                }
                continue;
            }
            doSessionErrUnlocked(xsink);
            return nullptr;
        }
        break;
    }

    SSH2Listener* sl = new SSH2Listener(listener, this, bound_port);
    listener_set.insert(sl);
    return new QoreObject(QC_SSH2LISTENER, getProgram(), sl);
}
#endif

#ifdef HAVE_LIBSSH2_CHANNEL_DIRECT_STREAMLOCAL
QoreObject *SSH2Client::openDirectStreamLocalChannel(ExceptionSink *xsink, const char *socket_path, const char *shost, int sport, int timeout_ms) {
    static const char *SSH2CLIENT_OPENDIRECTSTREAMLOCALCHANNEL_ERROR = "SSH2CLIENT-OPENDIRECTSTREAMLOCALCHANNEL-ERROR";

#ifndef _Q_WINDOWS
    // the server connects to the socket, which is on the server's host: the network sandbox must allow a UNIX socket
    // connection to the path, as for a connection through a proxy
    if (ssh2_check_unix_socket_access(socket_path, false, xsink)) {
        return nullptr;
    }
#endif

    AutoLocker al(m);

    if (!sshConnectedUnlocked()) {
        xsink->raiseException(SSH2CLIENT_NOT_CONNECTED, "cannot call SSH2Client::openDirectStreamLocalChannel() while client is not connected");
        return nullptr;
    }

    BlockingHelper bh(this);

    LIBSSH2_CHANNEL *channel;
    while (true) {
        channel = libssh2_channel_direct_streamlocal_ex(ssh_session, socket_path, shost, sport);
        if (!channel) {
            if (libssh2_session_last_error(ssh_session, 0, 0, 0) == LIBSSH2_ERROR_EAGAIN) {
                if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, SSH2CLIENT_OPENDIRECTSTREAMLOCALCHANNEL_ERROR, "SSH2Client::openDirectStreamLocalChannel", timeout_ms)) {
                    return nullptr;
                }
                continue;
            }
            doSessionErrUnlocked(xsink);
            return nullptr;
        }
        break;
    }

    return registerChannelUnlocked(channel);
}
#endif

SSH2Channel* SSH2Client::scpGetChannel(ExceptionSink *xsink, const char *path, int timeout_ms, QoreHashNode *statinfo,
        int64* size) {
    static const char *SSH2CLIENT_SCPGET_ERROR = "SSH2CLIENT-SCPGET-ERROR";

    AutoLocker al(m);

    if (!sshConnectedUnlocked()) {
        xsink->raiseException(SSH2CLIENT_NOT_CONNECTED, "cannot call SSH2Client::scpGet() while client is not connected");
        return nullptr;
    }

    BlockingHelper bh(this);

#ifdef HAVE_LIBSSH2_SCP_RECV2
    libssh2_struct_stat sb;
    LIBSSH2_CHANNEL *channel;
    while (true) {
        channel = libssh2_scp_recv2(ssh_session, path, &sb);
        if (!channel) {
            if (libssh2_session_last_error(ssh_session, 0, 0, 0) == LIBSSH2_ERROR_EAGAIN) {
                if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, SSH2CLIENT_SCPGET_ERROR, "SSH2Client::scpGet", timeout_ms)) {
                    return nullptr;
                }
                continue;
            }
            doSessionErrUnlocked(xsink);
            return nullptr;
        }
        break;
    }

    // write file status info to statinfo if available
    if (statinfo) {
        map_ssh2_sbuf_to_hash(statinfo, &sb, xsink);
    }
#else
    struct stat sb;
    LIBSSH2_CHANNEL *channel;
    while (true) {
        channel = libssh2_scp_recv(ssh_session, path, &sb);
        if (!channel) {
            if (libssh2_session_last_error(ssh_session, 0, 0, 0) == LIBSSH2_ERROR_EAGAIN) {
                if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, SSH2CLIENT_SCPGET_ERROR, "SSH2Client::scpGet", timeout_ms)) {
                    return nullptr;
                }
                continue;
            }
            doSessionErrUnlocked(xsink);
            return nullptr;
        }
        break;
    }

    // write file status info to statinfo if available
    if (statinfo) {
        map_ssh2_sbuf_to_hash(statinfo, &sb, xsink);
    }
#endif
    if (size) {
        *size = sb.st_size;
    }

    // the channel is registered with the lock held, so a concurrent disconnect closes it with the session
    return registerChannelUnlockedRaw(channel);
}

QoreObject *SSH2Client::scpGet(ExceptionSink *xsink, const char *path, int timeout_ms, QoreHashNode *statinfo) {
    SSH2Channel* c = scpGetChannel(xsink, path, timeout_ms, statinfo);
    return c ? new QoreObject(QC_SSH2CHANNEL, getProgram(), c) : nullptr;
}

void SSH2Client::scpGet(ExceptionSink *xsink, const char *path, OutputStream *os, int timeout_ms) {
    static const char* SSH2CLIENT_SCPGET_ERROR = "SSH2CLIENT-SCPGET-ERROR";

    int64 size = 0;
    std::unique_ptr<SSH2Channel> c(scpGetChannel(xsink, path, timeout_ms, nullptr, &size));
    if (!c) {
        assert(*xsink);
        return;
    }
    if (!c->sendEof(xsink, timeout_ms)) {
        char buffer[4096];
        while (size > 0) {
            int64 rc = c->read(xsink, buffer, QORE_MIN((int64)sizeof(buffer), size), 0, timeout_ms);
            if (*xsink) {
                return;
            }
            if (!rc) {
                xsink->raiseException(SSH2CLIENT_SCPGET_ERROR, "the server ended the transfer of '%s' " QLLD " bytes "
                    "before the end of the file", path, size);
                return;
            }
            os->write(buffer, rc, xsink);
            if (*xsink) {
                return;
            }
            size -= rc;
        }
        // the server sends its status after the data: a zero byte, or another one and a message; if it cannot read the
        // file to its end, it sends other data in place of the rest
        int64 rc = c->read(xsink, buffer, sizeof(buffer), 0, timeout_ms);
        if (*xsink) {
            return;
        }
        if (rc && buffer[0]) {
            QoreString msg(buffer + 1, rc - 1);
            msg.trim();
            xsink->raiseException(SSH2CLIENT_SCPGET_ERROR, "the server could not send all of '%s': %s", path, msg.c_str());
            return;
        }
        if (!c->waitEof(xsink, timeout_ms)) {
            c->waitClosed(xsink, timeout_ms);
        }
    }
}

SSH2Channel* SSH2Client::scpPutChannel(ExceptionSink *xsink, const char *path, size_t size, int mode, long mtime, long atime, int timeout_ms) {
    static const char *SSH2CLIENT_SCPPUT_ERROR = "SSH2CLIENT-SCPPUT-ERROR";

    AutoLocker al(m);

    if (!sshConnectedUnlocked()) {
        xsink->raiseException(SSH2CLIENT_NOT_CONNECTED, "cannot call SSH2Client::scpPut() while client is not connected");
        return 0;
    }

    BlockingHelper bh(this);

    LIBSSH2_CHANNEL *channel;
    while (true) {
#ifdef HAVE_LIBSSH2_SCP_SEND64
        channel = libssh2_scp_send64(ssh_session, path, mode, (libssh2_int64_t)size, (time_t)mtime, (time_t)atime);
#else
        channel = libssh2_scp_send_ex(ssh_session, path, mode, size, mtime, atime);
#endif
        if (!channel) {
            if (libssh2_session_last_error(ssh_session, 0, 0, 0) == LIBSSH2_ERROR_EAGAIN) {
                if (waitSocketUnlocked(xsink, SSH2CLIENT_TIMEOUT, SSH2CLIENT_SCPPUT_ERROR, "SSH2Client::scpPut", timeout_ms)) {
                    return nullptr;
                }
                continue;
            }
            doSessionErrUnlocked(xsink);
            return nullptr;
        }
        break;
    }
    // the channel is registered with the lock held, so a concurrent disconnect closes it with the session
    return registerChannelUnlockedRaw(channel);
}

QoreObject *SSH2Client::scpPut(ExceptionSink *xsink, const char *path, size_t size, int mode, long mtime, long atime, int timeout_ms) {
    SSH2Channel* c = scpPutChannel(xsink, path, size, mode, mtime, atime, timeout_ms);
    return c ? new QoreObject(QC_SSH2CHANNEL, getProgram(), c) : nullptr;
}

void SSH2Client::scpPut(ExceptionSink *xsink, const char *path, InputStream *is, size_t size, int mode, long mtime, long atime, int timeout_ms) {
    static const char *SSH2CLIENT_SCPPUT_ERROR = "SSH2CLIENT-SCPPUT-ERROR";

    std::unique_ptr<SSH2Channel> c(scpPutChannel(xsink, path, size, mode, mtime, atime, timeout_ms));
    if (!c) {
        assert(*xsink);
        return;
    }

    bool complete = true;
    char buffer[4096];
    while (size > 0) {
        int64 limit = QORE_MIN(sizeof(buffer), size);
        int64 r = is->read(buffer, limit, xsink);
        if (*xsink) {
            complete = false;
            break;
        }
        if (r < 0 || r > limit) {
            xsink->raiseException(SSH2CLIENT_SCPPUT_ERROR, "the input stream says that it read " QLLD " bytes, with a "
                "limit of " QLLD, r, limit);
            complete = false;
            break;
        }
        if (r == 0) {
            xsink->raiseException(SSH2CLIENT_SCPPUT_ERROR, "Unexpected end of stream");
            complete = false;
            break;
        }
        c->write(xsink, buffer, r, 0, timeout_ms);
        if (*xsink) {
            complete = false;
            break;
        }
        size -= r;
    }

    if (complete) {
        if (!c->sendEof(xsink, timeout_ms)) {
            if (!c->waitEof(xsink, timeout_ms)) {
                c->waitClosed(xsink, timeout_ms);
            }
        }
    }
    // On failure, let c's destructor close the channel immediately without waiting for the server's end status.
}

#ifdef _QORE_HAS_SOCKET_PERF_API
void SSH2Client::clearWarningQueue(ExceptionSink* xsink) {
   AutoLocker al(m);
   socket.clearWarningQueue(xsink);
}

void SSH2Client::setWarningQueue(ExceptionSink* xsink, int64 warning_ms, int64 warning_bs, Queue* wq, QoreValue arg, int64 min_ms) {
    AutoLocker al(m);
    socket.setWarningQueue(xsink, warning_ms, warning_bs, wq, arg, min_ms);
}

QoreHashNode* SSH2Client::getUsageInfo() const {
   AutoLocker al(m);
   return socket.getUsageInfo();
}

void SSH2Client::clearStats() {
   AutoLocker al(m);
   socket.clearStats();
}
#endif
