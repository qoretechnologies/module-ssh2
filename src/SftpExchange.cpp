// Copyright 2026 Qore Technologies, s.r.o.
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "SFTPClient.h"

#include <qore/ScopeGuard.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <array>
#include <cassert>
#include <climits>
#include <memory>

namespace {
std::string field(const QoreHashNode* spec, const char* key) {
    // a short string is held in the value itself
    QoreStringDataHelper value(spec->getKeyValue(key));
    return value ? std::string(value.c_str(), value.size()) : std::string();
}

std::string hex(const unsigned char* data, size_t len) {
    static const char digits[] = "0123456789abcdef";
    std::string result(len * 2, '0');
    for (size_t i = 0; i < len; ++i) {
        result[2 * i] = digits[data[i] >> 4];
        result[2 * i + 1] = digits[data[i] & 15];
    }
    return result;
}

// A unique spelling matters because the absolute path forms part of the receipt identity.
bool absolutePath(const std::string& path) {
    return !path.empty() && path[0] == '/' && path.size() < 32768
        && path.find('\0') == path.npos && path.find("//") == path.npos
        && path.find("/./") == path.npos && path.find("/../") == path.npos
        && path.substr(path.find_last_of('/') + 1) != "."
        && path.substr(path.find_last_of('/') + 1) != "..";
}

bool isDigest(const std::string& value) {
    return value.size() == 64 && value.find_first_not_of("0123456789abcdef") == value.npos;
}

bool supportedProfile(const std::string& profile) {
    if (LIBSSH2_VERSION_NUM < 0x010b01 || !libssh2_version(0x010b01)) {
        return false;
    }
#ifdef HAVE_LIBSSH2_POSIX_RENAME
    if (profile == "openssh-posix") {
        return true;
    }
#endif
    return profile == "hosted-immutable";
}

bool qualifiedServer(LIBSSH2_SESSION* session, const std::string& profile) {
#ifdef HAVE_LIBSSH2_SERVER_BANNER
    const char* id = libssh2_session_banner_get(session);
    if (id) {
        std::string banner(id);
        banner.erase(banner.find_last_not_of("\r\n") + 1);
        if (profile == "openssh-posix") {
            return banner.compare(0, 16, "SSH-2.0-OpenSSH_") == 0;
        }
        auto pos = banner.find_last_of(" -");
        return pos != banner.npos && banner.substr(pos + 1) == "QoreStagedSFTP_1";
    }
#endif
    return false;
}
}

// Exposed so that callers (and tests) can tell whether this build can run the verified SFTP exchange for a profile
// without attempting one.  It is the authoritative gate used by the exchange itself (the anonymous-namespace
// supportedProfile() above): true only when both the compiled and the runtime libssh2 are 1.11.1 or newer and, for
// the "openssh-posix" profile, POSIX rename is available.
bool ssh2_sftp_exchange_profile_supported(const std::string& profile) {
    return supportedProfile(profile);
}

SFTPClient::ExchangePeerStatus SFTPClient::prepareExchangeUnlocked(const std::string& profile,
        const std::string& pin, int timeout, std::string& fingerprint, ExceptionSink& err) {
    // a client that a stream callback or a poll operation owns is refused first, whatever the profile
    if (!stream_callbacks.empty() || checkPollOpUnlocked("SFTP exchange", &err)) {
        if (!err) {
            err.raiseException("SFTP-EXCHANGE-BUSY", "a stream callback owns this client");
        }
        return ExchangePeerStatus::Failed;
    }
    if (!supportedProfile(profile) || (profile == "hosted-immutable" && !isDigest(pin))) {
        err.raiseException("SFTP-EXCHANGE-UNSUPPORTED", "no qualified agreement for this endpoint profile");
        return ExchangePeerStatus::Unsupported;
    }
    auto status = ExchangePeerStatus::Failed;
    auto check_peer = [&]() {
        size_t size;
        int type;
        const char* key = libssh2_session_hostkey(ssh_session, &size, &type);
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned length;
        if (!key || !EVP_Digest(key, size, digest, &length, EVP_sha256(), nullptr)) {
            err.raiseException("SFTP-EXCHANGE-HOST", "could not fingerprint the negotiated host key");
            return false;
        }
        fingerprint = hex(digest, length);
        if ((!pin.empty() && pin != fingerprint) || (pin.empty() && !verify_host_key)
                || !qualifiedServer(ssh_session, profile)) {
            status = ExchangePeerStatus::Unsupported;
            err.raiseException("SFTP-EXCHANGE-UNSUPPORTED", "host key or listener does not match the endpoint agreement");
            return false;
        }
        return true;
    };
    if (sftp_session) {
        if (!check_peer()) {
            return status;
        }
    } else if (sftpConnectUnlocked(timeout, &err, check_peer, pin.empty())) {
        return status;
    }
    if (pin.empty() && !known_host_key_matched) {
        err.raiseException("SFTP-EXCHANGE-UNSUPPORTED", "the endpoint requires an enrolled host key or a pin");
        return ExchangePeerStatus::Unsupported;
    }
    return ExchangePeerStatus::Ready;
}

QoreListNode* SFTPClient::listExchangeDirectory(const QoreStringNode* path, const QoreStringNode* profile,
        const QoreStringNode* pin, int64 timeout, int64 max_entries, ExceptionSink* xsink) {
    std::string dir(path->c_str(), path->size());
    std::string agreement(profile->c_str(), profile->size());
    std::string fingerprint;
    std::string expected = pin ? std::string(pin->c_str(), pin->size()) : std::string();
    if (timeout <= 0 || timeout > INT_MAX || !absolutePath(dir) || (dir != "/" && dir.back() == '/')
            || (agreement == "hosted-immutable" && dir != "/inbound") || (pin && !isDigest(expected))) {
        xsink->raiseException("SFTP-EXCHANGE-ARG", "invalid exchange directory, host key pin or timeout");
        return nullptr;
    }
    AutoLocker lock(m);
    if (prepareExchangeUnlocked(agreement, expected, static_cast<int>(timeout), fingerprint, *xsink)
            != ExchangePeerStatus::Ready) {
        return nullptr;
    }
    return sftpListFullUnlocked(dir.c_str(), static_cast<int>(timeout), max_entries, xsink);
}

// Creates hard links on an OpenSSH server with its extension hardlink@openssh.com
/*  A link is never created over an existing name, and the server has no other way for file systems without hard links.
    The ordinary rename has one: it looks for the name and then renames, so two publishers can replace each other's
    file. libssh2 has no function for the extension, so the requests are sent on an SFTP channel of their own.

    The lock of the client is held as long as an object lives, and the session is in non-blocking mode. A wait that
    fails, here or in another request of the client, disconnects the client: then the session is freed, and the channel
    with it.
*/
class SftpHardLink {
public:
    // the status of a request that the server has answered
    static constexpr uint32_t NoStatus = 0xffffffff;

    SftpHardLink(SFTPClient& client, int timeout, ExceptionSink& err) : client(client), timeout(timeout), err(err) {
    }

    ~SftpHardLink() {
        // an error of the close does not change the result of the requests
        ExceptionSink close_err;
        close(close_err);
        close_err.clear();
    }

    // Closes the channel and waits for the server's answer. Returns false with an exception if the wait failed; the
    // client is disconnected then. The client can be disconnected before as well: that has freed the channel.
    bool close(ExceptionSink& xsink) {
        bool ok = true;
        while (ok && channel && client.ssh_session && libssh2_channel_free(channel) == LIBSSH2_ERROR_EAGAIN) {
            ok = wait(xsink);
        }
        channel = nullptr;
        return ok;
    }

    SftpHardLink(const SftpHardLink&) = delete;
    SftpHardLink& operator=(const SftpHardLink&) = delete;

    // Opens the channel; returns false with an exception if that fails. unsupported() tells if the server refuses it or
    // does not have the extension.
    bool open() {
        while (!(channel = libssh2_channel_open_session(client.ssh_session))) {
            int rc = libssh2_session_last_errno(client.ssh_session);
            if (rc != LIBSSH2_ERROR_EAGAIN) {
                return rc == LIBSSH2_ERROR_CHANNEL_FAILURE ? refuse("the server allows no second channel")
                    : fail("open", rc);
            }
            if (!wait(err)) {
                return false;
            }
        }
        int rc;
        while ((rc = libssh2_channel_subsystem(channel, "sftp")) == LIBSSH2_ERROR_EAGAIN) {
            if (!wait(err)) {
                return false;
            }
        }
        if (rc) {
            return fail("subsystem", rc);
        }
        std::string request(1, static_cast<char>(Init));
        number(request, 3);
        std::string reply;
        if (!send(request) || !receive(reply)) {
            return false;
        }
        size_t pos = 1;
        uint32_t version;
        if (reply[0] != static_cast<char>(Version) || !number(reply, pos, version) || version != 3) {
            return fail("version", 0);
        }
        std::string name, data;
        while (pos < reply.size()) {
            if (!text(reply, pos, name) || !text(reply, pos, data)) {
                return fail("version", 0);
            }
            if (name == Extension && data == "1") {
                return true;
            }
        }
        return refuse("the server does not have the extension hardlink@openssh.com");
    }

    // Creates a link; returns the SFTP status of the server's answer, or NoStatus with an exception if there is none;
    // then the link can be there or not
    uint32_t link(const std::string& existing, const std::string& created) {
        assert(channel && client.ssh_session);
        std::string request(1, static_cast<char>(Extended));
        number(request, ++id);
        for (const std::string& s : {std::string(Extension), existing, created}) {
            number(request, static_cast<uint32_t>(s.size()));
            request += s;
        }
        std::string reply;
        if (!send(request) || !receive(reply)) {
            return NoStatus;
        }
        size_t pos = 1;
        uint32_t reply_id, status;
        if (reply[0] != static_cast<char>(Status) || !number(reply, pos, reply_id) || reply_id != id
                || !number(reply, pos, status) || status == NoStatus) {
            fail("reply", 0);
            return NoStatus;
        }
        return status;
    }

    // true if the server cannot create hard links for this client
    bool unsupported() const {
        return is_unsupported;
    }

private:
    enum Type : unsigned char { Init = 1, Version = 2, Status = 101, Extended = 200 };
    static constexpr const char* Extension = "hardlink@openssh.com";
    // OpenSSH's own limit
    static constexpr uint32_t MaxPacket = 256 * 1024;

    SFTPClient& client;
    const int timeout;
    ExceptionSink& err;
    LIBSSH2_CHANNEL* channel = nullptr;
    uint32_t id = 0;
    bool is_unsupported = false;

    // returns false with an exception if the wait failed; the client is disconnected then
    bool wait(ExceptionSink& xsink) {
        return !client.waitSocketUnlocked(&xsink, "SFTPCLIENT-TIMEOUT", "SFTP-EXCHANGE-IO", "SFTP exchange", timeout);
    }

    bool refuse(const char* why) {
        is_unsupported = true;
        err.raiseException("SFTP-EXCHANGE-NO-LINKS", "the server cannot protect an existing file from being "
            "replaced: %s", why);
        return false;
    }

    bool fail(const char* operation, int rc) {
        err.raiseException("SFTP-EXCHANGE-IO", "hard link channel: %s failed (libssh2 %d)", operation, rc);
        return false;
    }

    static void number(std::string& to, uint32_t n) {
        for (int shift = 24; shift >= 0; shift -= 8) {
            to += static_cast<char>(n >> shift & 0xff);
        }
    }

    // reads a number at the position and moves it; returns false if the packet ends before
    static bool number(const std::string& from, size_t& pos, uint32_t& n) {
        if (from.size() - pos < 4) {
            return false;
        }
        n = 0;
        for (int i = 0; i < 4; ++i) {
            n = n << 8 | static_cast<unsigned char>(from[pos++]);
        }
        return true;
    }

    static bool text(const std::string& from, size_t& pos, std::string& s) {
        uint32_t size;
        if (!number(from, pos, size) || from.size() - pos < size) {
            return false;
        }
        s.assign(from, pos, size);
        pos += size;
        return true;
    }

    bool send(const std::string& body) {
        std::string packet;
        number(packet, static_cast<uint32_t>(body.size()));
        packet += body;
        for (size_t offset = 0; offset < packet.size(); ) {
            auto rc = libssh2_channel_write(channel, packet.data() + offset, packet.size() - offset);
            if (rc == LIBSSH2_ERROR_EAGAIN || !rc) {
                if (!wait(err)) {
                    return false;
                }
            } else if (rc < 0) {
                return fail("write", static_cast<int>(rc));
            } else {
                offset += rc;
            }
        }
        return true;
    }

    // reads one packet with at least its type
    bool receive(std::string& body) {
        std::string header(4, '\0');
        if (!read(header)) {
            return false;
        }
        size_t pos = 0;
        uint32_t size;
        number(header, pos, size);
        if (!size || size > MaxPacket) {
            return fail("read", 0);
        }
        body.assign(size, '\0');
        return read(body);
    }

    bool read(std::string& to) {
        for (size_t offset = 0; offset < to.size(); ) {
            auto rc = libssh2_channel_read(channel, &to[offset], to.size() - offset);
            if (rc == LIBSSH2_ERROR_EAGAIN || (!rc && !libssh2_channel_eof(channel))) {
                if (!wait(err)) {
                    return false;
                }
            } else if (rc <= 0) {
                return fail("read", static_cast<int>(rc));
            } else {
                offset += rc;
            }
        }
        return true;
    }
};

class SftpExchange {
public:
    SftpExchange(SFTPClient& client, InputStream* input, const QoreStringNode* local_path,
            const QoreHashNode* spec, int timeout, QoreHashNode& receipt, ExceptionSink& err)
        : client(client), input(input), local(local_path ? std::string(local_path->c_str(), local_path->size()) : ""),
          remote(field(spec, "remote_path")), directory(field(spec, "staging_dir")), profile(field(spec, "profile")),
          policy(field(spec, "collision_policy")), pin(field(spec, "host_key_sha256")),
          expected(spec->existsKeyValue("length") ? spec->getKeyValue("length").getAsBigInt() : -1),
          pin_given(!spec->getKeyValue("host_key_sha256").isNothing()),
          digest_given(!spec->getKeyValue("sha256").isNothing()), expected_digest(field(spec, "sha256")),
          timeout(timeout), receipt(receipt), err(err),
          handle(&client, "SFTP-EXCHANGE-ERROR", "SFTP exchange", timeout, &err) {
    }

    void run() {
        set("host", client.getHost());
        set("principal", client.getUser());
        receipt.setKeyValue("port", client.getPort(), &err);
        set("remote_path", remote);
        set("profile", profile);
        set("collision_policy", policy);
        receipt.setKeyValue("expected_length", expected, &err);
        if (digest_given) {
            set("expected_sha256", expected_digest);
        }
        if (!input) {
            set("local_path", local);
        }
        if (!absolutePath(remote) || remote.back() == '/' || expected < 0
                || remote.compare(remote.find_last_of('/') + 1, 12, ".qore-stage-") == 0
                || (digest_given && !isDigest(expected_digest))
                || (pin_given && !isDigest(pin))
                || (input && (!absolutePath(directory) || (directory != "/" && directory.back() == '/')))
                || (!input && (!q_absolute_path(local.c_str()) || local.find('\0') != local.npos))) {
            err.raiseException("SFTP-EXCHANGE-ARG", "invalid path, length or SHA-256 in exchange agreement");
            return;
        }
        if (!supportedProfile(profile) || !qualified()) {
            outcome = "unsupported";
            err.raiseException("SFTP-EXCHANGE-UNSUPPORTED", "no qualified commit contract for this profile and policy");
            return;
        }
        // only the hosted backend keeps a committed file unchanged for all writers; with OpenSSH, no-replace applies to
        // the file that this client publishes
        if (!input && profile != "hosted-immutable" && !digest_given) {
            err.raiseException("SFTP-EXCHANGE-ARG", "a replaceable path requires a producer SHA-256");
            return;
        }
        // the local path is checked against the sandbox of the calling code before any connection is made; the
        // staging file next to it is checked again when it is created
        if (!input) {
            QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
            if (smh && !smh->checkFilesystemAccess(local.c_str(), QSEC_CREATE | QSEC_WRITE | QSEC_DELETE, &err)) {
                return;
            }
        }
        std::string fingerprint;
        auto peer = client.prepareExchangeUnlocked(profile, pin, timeout, fingerprint, err);
        if (!fingerprint.empty()) {
            set("host_key_sha256", fingerprint);
        }
        if (peer != SFTPClient::ExchangePeerStatus::Ready) {
            if (peer == SFTPClient::ExchangePeerStatus::Unsupported) {
                outcome = "unsupported";
            }
            return;
        }
        if (!digest || !EVP_DigestInit_ex(digest.get(), EVP_sha256(), nullptr)) {
            err.raiseException("SFTP-EXCHANGE-DIGEST", "could not initialize SHA-256");
            return;
        }
        unsigned char nonce[16];
        if (RAND_bytes(nonce, sizeof(nonce)) != 1) {
            err.raiseException("SFTP-EXCHANGE-STAGE", "could not generate a private staging name");
            return;
        }
        std::string suffix = ".qore-stage-" + hex(nonce, sizeof(nonce));
        BlockingHelper nonblocking(&client);
        if (input) {
            stage = (directory == "/" ? "/" : directory + "/") + suffix;
            if (stage == remote) {
                err.raiseException("SFTP-EXCHANGE-STAGE", "staging and final paths must be distinct");
                return;
            }
            set("staging_path", stage);
            publish();
        } else {
            auto pos = local.find_last_of(
#ifdef _WIN32
                "/\\"
#else
                "/"
#endif
            );
            stage = local.substr(0, pos == local.npos ? 0 : pos + 1) + suffix;
            if (stage == local) {
                err.raiseException("SFTP-EXCHANGE-STAGE", "staging and final paths must be distinct");
                return;
            }
            acquire();
        }
    }

    const char* outcome = "failed";
    int64 observed = 0;

private:
    SFTPClient& client;
    InputStream* input;
    const std::string local, remote, directory, profile, policy, pin;
    const int64 expected;
    const bool pin_given;
    const bool digest_given;
    const std::string expected_digest;
    const int timeout;
    QoreHashNode& receipt;
    ExceptionSink& err;
    QSftpHelper handle;
    std::string stage;
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> digest{EVP_MD_CTX_new(), EVP_MD_CTX_free};

    void set(const char* key, const std::string& value) {
        receipt.setKeyValue(key, new QoreStringNode(value), &err);
    }

    bool qualified() const {
        if (profile == "hosted-immutable" && policy == "no-replace") {
            // This selects the operator-qualified staged backend, scoped to the configured principal and roots.
            return isDigest(pin) && remote.compare(0, 9, "/inbound/") == 0
                && remote.find('/', 9) == remote.npos && (!input || directory == "/staging");
        }
        return profile == "openssh-posix" && (policy == "replace" || policy == "no-replace");
    }

    void protocolError(const char* operation, int rc) {
        err.raiseException("SFTP-EXCHANGE-IO", "%s failed (libssh2 %d, SFTP %lu)", operation, rc,
            client.sftp_session ? libssh2_sftp_last_error(client.sftp_session) : 0UL);
    }

    bool open(const std::string& path, unsigned long flags) {
        do {
            handle.assign(libssh2_sftp_open(client.sftp_session, path.c_str(), flags, 0600));
            if (handle) {
                return true;
            }
            int rc = libssh2_session_last_errno(client.ssh_session);
            if (rc != LIBSSH2_ERROR_EAGAIN) {
                protocolError("open", rc);
                return false;
            }
        } while (!handle.waitSocket());
        return false;
    }

    bool close() {
        int rc = handle.close();
        if (rc && !err) {
            protocolError("close", rc);
        }
        return !rc && !err;
    }

    bool update(const char* bytes, size_t size) {
        if (size > static_cast<uint64_t>(expected - observed)) {
            err.raiseException("SFTP-EXCHANGE-LENGTH", "stream exceeds the declared length");
            return false;
        }
        if (!EVP_DigestUpdate(digest.get(), bytes, size)) {
            err.raiseException("SFTP-EXCHANGE-DIGEST", "could not update SHA-256");
            return false;
        }
        return true;
    }

    bool verify() {
        unsigned char bytes[EVP_MAX_MD_SIZE];
        unsigned length;
        if (!EVP_DigestFinal_ex(digest.get(), bytes, &length)) {
            err.raiseException("SFTP-EXCHANGE-DIGEST", "could not finalize SHA-256");
            return false;
        }
        std::string actual = hex(bytes, length);
        set("sha256", actual);
        if (observed != expected || (digest_given && actual != expected_digest)) {
            err.raiseException("SFTP-EXCHANGE-VERIFY", "content differs from the declared length or producer SHA-256");
            return false;
        }
        set("version", actual);
        return !qore_check_cancel(&err, "SFTP exchange commit");
    }

    // Returns true if the final path exists, also as a link without a target. An error of the check is not raised, as
    // it would hide that of the rename.
    bool targetExists() {
        ExceptionSink check_err;
        bool exists = false;
        {
            QSftpHelper check(&client, "SFTP-EXCHANGE-IO", "check final path", timeout, &check_err);
            LIBSSH2_SFTP_ATTRIBUTES attrs;
            int rc;
            while ((rc = libssh2_sftp_stat_ex(client.sftp_session, remote.c_str(), remote.size(), LIBSSH2_SFTP_LSTAT,
                    &attrs)) == LIBSSH2_ERROR_EAGAIN) {
                if (check.waitSocket()) {
                    break;
                }
            }
            exists = !rc;
        }
        check_err.clear();
        return exists;
    }

    // true if the server decides with a hard link which publisher gets the name
    bool useLink() const {
        return profile == "openssh-posix" && policy == "no-replace";
    }

    void removeFile(const std::string& path) {
        ExceptionSink cleanup_err;
        QSftpHelper cleanup_handle(&client, "SFTP-EXCHANGE-CLEANUP", "remove stage", timeout, &cleanup_err);
        while (client.sftp_session
                && libssh2_sftp_unlink(client.sftp_session, path.c_str()) == LIBSSH2_ERROR_EAGAIN) {
            if (cleanup_handle.waitSocket()) {
                break;
            }
        }
        cleanup_err.clear();
    }

    // Publishes the stage with a hard link. Returns true if the stage is to be removed: that is after each answer of
    // the server, but not if it is not known whether the link is there.
    bool publishLink() {
        SftpHardLink link(client, timeout, err);
        if (!link.open()) {
            if (link.unsupported()) {
                outcome = "unsupported";
            }
            // the link was not asked for
            return true;
        }
        outcome = "indeterminate";
        uint32_t status = link.link(stage, remote);
        if (status == SftpHardLink::NoStatus) {
            return false;
        }
        if (status == LIBSSH2_FX_OK) {
            outcome = "confirmed";
            return true;
        }
        if (status == LIBSSH2_FX_NO_CONNECTION || status == LIBSSH2_FX_CONNECTION_LOST) {
            // the server itself does not know the result
            err.raiseException("SFTP-EXCHANGE-IO", "commit failed (SFTP %u)", status);
            return false;
        }
        outcome = "failed";
        // SFTP v3 has no status for an existing file: OpenSSH reports a general failure
        if (status == LIBSSH2_FX_FAILURE && targetExists()) {
            err.raiseException("SFTP-EXCHANGE-EXISTS", "'%s' exists already and was not replaced", remote.c_str());
            return true;
        }
        // A file system without hard links is reported in several ways, one of them is a missing permission. In the
        // staging directory this client may create files, so if a link is refused there too, there are no hard links.
        if (client.sftp_session && status != LIBSSH2_FX_NO_SUCH_FILE) {
            std::string probe = stage + ".link";
            uint32_t probe_status = status == LIBSSH2_FX_OP_UNSUPPORTED ? status : link.link(stage, probe);
            if (probe_status == SftpHardLink::NoStatus) {
                // this error is raised already; the answer to the publication is known
                return true;
            }
            if (probe_status == LIBSSH2_FX_OK) {
                removeFile(probe);
            } else {
                outcome = "unsupported";
                err.raiseException("SFTP-EXCHANGE-NO-LINKS", "the server cannot protect an existing file from being "
                    "replaced: it refuses hard links in the staging directory too (SFTP %u)", probe_status);
                return true;
            }
        }
        err.raiseException("SFTP-EXCHANGE-IO", "commit failed (SFTP %u)", status);
        return true;
    }

    void publish() {
        if (useLink()) {
            // a server that cannot protect an existing file is refused before anything is written; the channel is
            // closed again, as the code of the input stream can take long and can disconnect the client
            SftpHardLink link(client, timeout, err);
            if (!link.open()) {
                if (link.unsupported()) {
                    outcome = "unsupported";
                }
                return;
            }
            // nothing is written yet, and without a connection nothing can be
            if (!link.close(err)) {
                return;
            }
        }
        if (!open(stage, LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_EXCL)) {
            return;
        }
        // Remove only an exclusively acquired stage, on the original session and before an uncertain commit.
        bool owned = true;
        ScopeGuard cleanup = MakeGuard([&]() {
            handle.tryClose();
            if (owned && client.sftp_session) {
                removeFile(stage);
            }
        });
        std::array<char, 32768> buf;
        while (!qore_check_cancel(&err, "SFTP upload")) {
            int64 n;
            {
                SFTPClient::StreamCallbackHelper callback(client, handle);
                AutoUnlocker unlock(client.m);
                n = input->read(buf.data(), buf.size(), &err);
            }
            if (!handle) {
                owned = false;
                err.raiseException("SFTP-EXCHANGE-DISCONNECTED", "session closed during input stream read");
                return;
            }
            client.setBlockingUnlocked(false);
            if (err) {
                return;
            }
            if (!n) {
                break;
            }
            if (n < 0 || static_cast<uint64_t>(n) > buf.size()) {
                err.raiseException("SFTP-EXCHANGE-STREAM", "invalid input stream read length");
                return;
            }
            if (!update(buf.data(), n)) {
                return;
            }
            int64 offset = 0;
            while (offset < n) {
                if (qore_check_cancel(&err, "SFTP write")) {
                    return;
                }
                auto rc = libssh2_sftp_write(*handle, buf.data() + offset, n - offset);
                if (rc == LIBSSH2_ERROR_EAGAIN || !rc) {
                    if (handle.waitSocket()) {
                        return;
                    }
                } else if (rc < 0) {
                    protocolError("write", rc);
                    return;
                } else {
                    offset += rc;
                    observed += rc;
                }
            }
        }
        if (err || !close() || !verify()) {
            return;
        }
        if (useLink()) {
            owned = publishLink();
            return;
        }
        owned = false;
        outcome = "indeterminate";
        int rc;
        do {
#ifdef HAVE_LIBSSH2_POSIX_RENAME
            if (policy == "replace") {
                rc = libssh2_sftp_posix_rename(client.sftp_session, stage.c_str(), remote.c_str());
            } else
#endif
            {
                rc = libssh2_sftp_rename_ex(client.sftp_session, stage.c_str(), stage.size(), remote.c_str(),
                    remote.size(), 0);
            }
            if (rc == LIBSSH2_ERROR_EAGAIN && handle.waitSocket()) {
                return;
            }
        } while (rc == LIBSSH2_ERROR_EAGAIN);
        if (!rc) {
            outcome = "confirmed";
            return;
        }
        unsigned long status = libssh2_sftp_last_error(client.sftp_session);
        if (rc == LIBSSH2_FX_OP_UNSUPPORTED || (rc == LIBSSH2_ERROR_SFTP_PROTOCOL
                && status == LIBSSH2_FX_OP_UNSUPPORTED)) {
            outcome = "unsupported";
            owned = true;
        } else if (rc == LIBSSH2_ERROR_SFTP_PROTOCOL && status != LIBSSH2_FX_OK
                && status != LIBSSH2_FX_CONNECTION_LOST && status != LIBSSH2_FX_NO_CONNECTION) {
            outcome = "failed";
            owned = true;
        }
        protocolError("commit", rc);
    }

    void acquire() {
        QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
        if (smh && (!smh->checkFilesystemAccess(local.c_str(), QSEC_CREATE | QSEC_WRITE | QSEC_DELETE, &err)
                || !smh->checkFilesystemAccess(stage.c_str(), QSEC_CREATE | QSEC_WRITE | QSEC_DELETE, &err))) {
            return;
        }
        QoreFile file;
        if (file.open2(&err, stage.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600)) {
            return;
        }
        ScopeGuard cleanup = MakeGuard([&]() {
            file.close();
            ::unlink(stage.c_str());
        });
        if (!open(remote, LIBSSH2_FXF_READ)) {
            return;
        }
        ScopeGuard close_handle = MakeGuard([&]() { handle.tryClose(); });
        std::array<char, 32768> buf;
        while (!qore_check_cancel(&err, "SFTP download")) {
            auto n = libssh2_sftp_read(*handle, buf.data(), buf.size());
            if (n == LIBSSH2_ERROR_EAGAIN) {
                if (handle.waitSocket()) {
                    return;
                }
                continue;
            }
            if (n < 0) {
                protocolError("read", n);
                return;
            }
            if (!n) {
                break;
            }
            if (!update(buf.data(), n)) {
                return;
            }
            if (file.write(buf.data(), n, &err) != n || err) {
                // A partial kernel write can precede a terminal error within QoreFile::write().
                size_t pos = file.getPos();
                if (pos != static_cast<size_t>(-1)) {
                    observed = static_cast<int64>(pos);
                }
                if (!err) {
                    err.raiseException("SFTP-EXCHANGE-LOCAL", "short write to private local stage");
                }
                return;
            }
            observed += n;
        }
        if (err || !close()) {
            return;
        }
        if (file.close(&err)) {
            if (!err) {
                err.raiseErrnoException("SFTP-EXCHANGE-LOCAL", errno, "could not close the local stage");
            }
            return;
        }
        if (!verify()) {
            return;
        }
        if (::rename(stage.c_str(), local.c_str())) {
            err.raiseErrnoException("SFTP-EXCHANGE-LOCAL", errno, "could not commit local file '%s'", local.c_str());
            return;
        }
        cleanup.Dismiss();
        outcome = "confirmed";
    }
};

QoreHashNode* SFTPClient::exchange(InputStream* input, const QoreStringNode* local, const QoreHashNode* spec,
        int64 timeout, ExceptionSink* xsink) {
    if (timeout <= 0 || timeout > INT_MAX) {
        xsink->raiseException("SFTP-EXCHANGE-ARG", "expected a positive network timeout in milliseconds");
        return nullptr;
    }
    AutoLocker lock(m);
    ReferenceHolder<QoreHashNode> receipt(new QoreHashNode(hashdeclSftpExchangeReceipt, xsink), xsink);
    ExceptionSink err;
    {
        SftpExchange op(*this, input, local, spec, static_cast<int>(timeout), **receipt, err);
        op.run();
        receipt->setKeyValue("length", op.observed, xsink);
        receipt->setKeyValue("outcome", new QoreStringNode(op.outcome), xsink);
    }
    if (err) {
        receipt->setKeyValue("error", QoreStringNodeValueHelper(err.getExceptionErr()).getReferencedValue(), xsink);
        receipt->setKeyValue("detail", QoreStringNodeValueHelper(err.getExceptionDesc()).getReferencedValue(), xsink);
        err.clear();
    }
    return receipt.release();
}
