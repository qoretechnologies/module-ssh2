/* -*- mode: c++; indent-tabs-mode: nil -*- */
/*
    SSH2Client.h

    libssh2 ssh2 client integration in Qore

    Qore Programming Language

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

#ifndef _QORE_SSH2CLIENT_H

#define _QORE_SSH2CLIENT_H

#include <functional>
#include "ssh2-module.h"

#include <qore/QoreSocket.h>
#include <qore/AbstractPollableIoObjectBase.h>
#ifdef _QORE_HAS_QUEUE_OBJECT
#include <qore/QoreQueue.h>
#endif

#include <time.h>
#include <stdarg.h>

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif

#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

// for maximum SSH2 performance, a 32K buffer is needed
#define QSSH2_BUFSIZE 32768
#define QSSH2_SFTP_WRITE_CHUNK_SIZE (256 * 1024)

// the buffer of an SFTP read of a whole file: libssh2 asks for up to four times the buffer ahead, so the size sets
// how much data is in flight on a link with a long round trip; sftp_read() returns the data that has arrived
// (libssh2 1.11.1); a read of 0 bytes is the end of the file, as libssh2 1.11.1 takes a data packet without data
// from the server for an error and does not return it as an empty read
#ifndef QSSH2_SFTP_READ_BUFSIZE
#define QSSH2_SFTP_READ_BUFSIZE (1024 * 1024)
#endif

// the number of SFTP reads of a file between two checks for a cancellation of the calling thread
#define QSSH2_SFTP_CANCEL_CHECK_INTERVAL 4

DLLLOCAL QoreClass *initSSH2ClientClass(QoreNamespace& ns);
DLLLOCAL extern qore_classid_t CID_SSH2CLIENT;

DLLLOCAL std::string mode2str(const int mode);
DLLLOCAL int method_type_from_string(const char* method_type, ExceptionSink* xsink);

#define QAUTH_PASSWORD             (1 << 0)
#define QAUTH_KEYBOARD_INTERACTIVE (1 << 1)
#define QAUTH_PUBLICKEY            (1 << 2)
#define QAUTH_AGENT                (1 << 3)

// 60 second keepalive defaut
#define QKEEPALIVE_DEFAULT  60

DLLLOCAL extern const char *SSH2_ERROR;
DLLLOCAL extern const char *SSH2_CONNECTED;

class SSH2Channel;
class SSH2Listener;
class BlockingHelper;
class SftpPollOperationPriv;

//! a single authentication attempt in an ordered authentication plan
/** The plan is built once from the client's configuration and the authentication methods
    advertised by the server; it gives the blocking connect path and the non-blocking poll
    operation a single definition of authentication policy and ordering, so the two cannot
    diverge.
*/
class Ssh2AuthAttempt {
public:
    enum Kind {
        AGENT,                  //!< SSH agent authentication
        PROVIDER,               //!< client identity provider candidates
        PUBKEY_FILE,            //!< public key authentication with key files
        PUBKEY_MEMORY,          //!< public key authentication with in-memory key data
        PASSWORD,               //!< password authentication
        KEYBOARD_INTERACTIVE,   //!< keyboard-interactive authentication with the password
    };

    //! the kind of authentication to attempt
    Kind kind;

    //! public key file path (\c PUBKEY_FILE) or public key data (\c PUBKEY_MEMORY); may be empty
    std::string pub_key;

    //! private key file path (\c PUBKEY_FILE) or private key data (\c PUBKEY_MEMORY)
    std::string priv_key;

    //! the passphrase for the private key
    std::string passphrase;

    DLLLOCAL Ssh2AuthAttempt(Kind kind) : kind(kind) {
    }

    DLLLOCAL Ssh2AuthAttempt(Kind kind, const char* pub, size_t pub_len, const char* priv, size_t priv_len,
            const char* pass) : kind(kind), pub_key(pub ? std::string(pub, pub_len) : std::string()),
            priv_key(priv ? std::string(priv, priv_len) : std::string()),
            passphrase(pass ? pass : "") {
    }

    //! returns the value to report from SSH2Base::getAuthenticatedWith() for this attempt
    DLLLOCAL const char* getAuthenticatedWith() const {
        switch (kind) {
            case AGENT: return "agent";
            case PASSWORD: return "password";
            case KEYBOARD_INTERACTIVE: return "keyboard-interactive";
            default: break;
        }
        return "publickey";
    }
};

typedef std::vector<Ssh2AuthAttempt> ssh2_auth_plan_t;

//! manages the lifecycle of an SSH agent connection used for authentication
/** Separating the agent handle from the authentication loop allows agent authentication to be
    driven either with blocking waits (SSH2Client::tryAgentAuth()) or one step at a time from a
    poll operation.

    The agent connection is always released in the destructor, including when a poll operation
    holding it is abandoned mid-flight.
*/
class Ssh2AgentHelper {
public:
    DLLLOCAL Ssh2AgentHelper(LIBSSH2_SESSION* session) : session(session) {
    }

    DLLLOCAL ~Ssh2AgentHelper() {
        reset();
    }

    //! connects to the agent and retrieves the identity list; returns 0 if usable, -1 if not
    DLLLOCAL int init();

    //! positions on the next identity; returns 0 if an identity is available, 1 if there are no more
    DLLLOCAL int nextIdentity();

    //! makes a single non-blocking authentication call with the current identity
    /** @return the libssh2 return code; \c LIBSSH2_ERROR_EAGAIN means that the call must be
        repeated when the socket is ready
    */
    DLLLOCAL int userauth(const char* user);

    //! releases the agent connection
    DLLLOCAL void reset();

private:
    LIBSSH2_SESSION* session;
#ifdef HAVE_LIBSSH2_AGENT_API
    LIBSSH2_AGENT* agent = nullptr;
    struct libssh2_agent_publickey* identity = nullptr;
    struct libssh2_agent_publickey* prev_identity = nullptr;
    bool connected = false;
#endif
    size_t identity_count = 0;
};

class AbstractDisconnectionHelper {
public:
    DLLLOCAL ~AbstractDisconnectionHelper() {
    }

    // called before a disconnect
    DLLLOCAL virtual void preDisconnect() = 0;
};

//! the private data of SSH2Base objects: an SSH connection
/** The class implements the C++ pollable I/O interface, so its objects can be polled with Socket::poll() and used with
    the async I/O controller, which keeps the descriptor of the connection open while it has it registered (see
    holdPollableDescriptor()).
*/
class SSH2Client : public AbstractPollableIoObjectBase {
    friend class SSH2Channel;
    friend class SSH2Listener;
    friend class BlockingHelper;
    friend class SFTPClient;
    friend class SftpExchange;
    friend class SftpHardLink;
    friend class SftpPollOperationPriv;

private:
    typedef std::set<SSH2Channel*> channel_set_t;

    // connection host
    std::string sshhost,
        // authentication
        sshuser,
        sshpass,
        sshkeys_pub,
        sshkeys_priv;

    // in-memory key data for authentication
    std::string sshkeys_priv_data,
        sshkeys_pub_data,
        sshkeys_passphrase;

    // known hosts verification
    std::string known_hosts_file;
    bool verify_host_key;
    bool known_host_key_matched = false;  // Negotiated key matched a previously enrolled key, protected by m.
    int host_key_policy;
    // The expected host key of this object (module-ssh2 issue 135): the raw SHA256 digest of the server's host key
    // blob, empty if no key is expected, and the required key type, empty if any type is accepted; protected by m.
    std::string expected_host_key_sha256;
    std::string expected_host_key_type;
    // The host key pin of an SFTPClient (qore#10391): the SHA256 digest of the server's host key blob in lowercase hex,
    // empty if none is set; a check in addition to all others, which does not make an unknown key acceptable as the
    // expected host key does; protected by m.
    std::string host_key_pin;
    // The SHA256 fingerprint ("SHA256:<base64>") and type of the host key of the current or last connection, set
    // when its host key check passed and cleared when a connection attempt starts; protected by m.
    std::string presented_host_key_fingerprint;
    std::string presented_host_key_type;
    QoreObject* host_key_store;
    QoreObject* client_identity_provider;
    int client_auth_order;
    int client_identity_fallback_policy;

    // algorithm preferences (method_type -> prefs string)
    std::map<int, std::string> method_prefs;
    std::string ssh_banner;

    // connection port
    uint32_t sshport;

    // keepalive interval in seconds (0 = disabled)
    int keepalive_interval;

    // whether to try SSH agent authentication
    bool use_agent;
    bool explicit_key_files;
    bool explicit_key_data;
    bool auto_key_files;
    // true if the automatic ~/.ssh/known_hosts file was omitted because the client was created by sandboxed code
    bool auto_known_hosts_omitted = false;
    // whether the client can log in with the name, key files and SSH agent of the user running the process; the
    // process-wide default when the client was created (never enabled by default for sandboxed callers), or the value
    // given to setProcessLogin()
    bool process_login = ssh2_get_default_process_login() && ssh2_caller_may_use_process_login();
    //! if process_login applies only to the current user name: trusted code allowed it for a client of sandboxed code
    bool process_login_fixed_user = false;
    //! if process_login was allowed with setProcessLogin(), and is not only the default of the process
    bool process_login_set = false;
    // whether sshuser is the name of the user running the process because no name was given
    bool auto_user = false;

    // the authentication methods advertised by the server in the current connect attempt
    std::string auth_methods;

    // server info
    const char *sshauthenticatedwith;
    bool connect_in_progress;

    // set while a non-blocking poll operation owns the session; the poll operation drives the
    // session from the caller's thread between poll waits, so no other operation may touch it
    bool poll_op_in_progress = false;

    // set of connected channels
    channel_set_t channel_set;

#ifdef HAVE_LIBSSH2_FORWARD_LISTEN
    typedef std::set<SSH2Listener*> listener_set_t;
    // set of active listeners
    listener_set_t listener_set;
#endif

protected:
    // socket object for the connection
    QoreSocket socket;

    //! keeps the descriptor of the connection open while a libssh2 session uses it
    /** libssh2 reads and writes the descriptor number it was given itself, so a close of the socket from another
        thread (closeIo(), called by the async I/O controller) must not release the number while the session can
        still use it: the close only shuts the descriptor down, and the descriptor is closed when this hold is
        released, after the session has been freed (see disconnectUnlocked()).
    */
    std::shared_ptr<void> session_fd_hold;

    //! the descriptor that session_fd_hold holds, which the session is given; -1 if there is none
    int session_fd = -1;

    //! how often a call that frees something was repeated after the connection was shut down; -1 if it was not
    int shut_repeats = -1;

    //! the most repetitions after the shutdown of a connection; libssh2 needs at most one for each object
    static constexpr int MaxShutRepeats = 1000;

    /*
        * close session/connection
        * free resources
        */
    DLLLOCAL virtual ~SSH2Client();

    DLLLOCAL void setKeysIntern();

    //! removes key files that were taken from the user running the process
    DLLLOCAL void removeAutoKeyFilesUnlocked();

    //! raises the exception for a connection that no authentication method was accepted for
    DLLLOCAL void raiseAuthErrorUnlocked(ExceptionSink* xsink) const;

    // sets the default known_hosts file (the local OS user's ~/.ssh/known_hosts) when filesystem
    // access is permitted; used to enable secure host key verification by default
    DLLLOCAL void setKnownHostsIntern();

    DLLLOCAL virtual void deref(ExceptionSink*) override;

    DLLLOCAL int startupUnlocked();

    //! keeps the descriptor of the connected socket open for the session that is about to use it
    /** @return 0 for OK, -1 if the socket was closed meanwhile (an exception is raised)
    */
    DLLLOCAL int holdSessionDescriptorUnlocked(const char* meth, ExceptionSink* xsink);

    //! shuts the connection down, so that libssh2 reads the end of the connection and never waits for the server again
    /** It uses the descriptor that libssh2 uses, which the session's hold keeps open.  QoreSocket::shutdown() does not
        do: the async I/O controller makes that call while the calling thread waits for it, and a thread that has been
        cancelled does not wait, so that the connection can still be up when it returns; a libssh2 call that is
        repeated until it is done would then never end.
    */
    DLLLOCAL void shutdownTransportUnlocked() {
        if (session_fd >= 0) {
#ifdef SHUT_RDWR
            ::shutdown(session_fd, SHUT_RDWR);
#else
            ::shutdown(session_fd, SD_BOTH);
#endif
            if (shut_repeats < 0) {
                shut_repeats = 0;
            }
        }
    }

    //! returns true if a libssh2 call that frees something must be repeated
    /** A call on a connection that has been shut down does not have to wait, as libssh2 reads the connection's end.
        If it says so nevertheless, the call is given up after \c MaxShutRepeats repetitions for the connection, and
        libssh2 keeps the object: the thread must not go on forever with the client locked.

        @param rc the return code of the call
    */
    DLLLOCAL bool mustRepeatUnlocked(int rc) {
        return rc == LIBSSH2_ERROR_EAGAIN && (shut_repeats < 0 || ++shut_repeats <= MaxShutRepeats);
    }

    //! closes the socket and releases the session's hold of its descriptor
    /** must only be called once no libssh2 session uses the descriptor any more
    */
    DLLLOCAL void closeTransportUnlocked() {
        socket.close();
        // the descriptor is closed now, unless the async I/O controller still has it registered
        session_fd_hold.reset();
        session_fd = -1;
        shut_repeats = -1;
    }
    DLLLOCAL int sshConnectedUnlocked();
    DLLLOCAL bool sshSessionActiveUnlocked() const {
        return connect_in_progress || poll_op_in_progress || ssh_session;
    }

    //! Raises an exception if a non-blocking poll operation owns the session
    /** @return 0 for OK, -1 if an exception was raised
    */
    DLLLOCAL int checkPollOpUnlocked(const char* meth, ExceptionSink* xsink) const {
        if (poll_op_in_progress) {
            xsink && xsink->raiseException("SSH2-POLL-IN-PROGRESS",
                "cannot call %s() while a non-blocking poll operation is in progress on this object", meth);
            return -1;
        }
        return 0;
    }

    class ConnectInProgressHelper {
    private:
        SSH2Client& client;

    public:
        DLLLOCAL ConnectInProgressHelper(SSH2Client& n_client) : client(n_client) {
            assert(!client.connect_in_progress);
            client.connect_in_progress = true;
        }

        DLLLOCAL ~ConnectInProgressHelper() {
            client.connect_in_progress = false;
        }
    };

    DLLLOCAL int sshConnectUnlocked(int timeout_ms, ExceptionSink* xsink,
        const std::function<bool()>& check_peer = {}, bool require_known = false);

    // ==========================================================================================
    // connect stages shared by the blocking connect path and the non-blocking poll operation;
    // each stage is free of blocking waits on the SSH socket so that both drivers can use it
    // ==========================================================================================

    //! validates the connection configuration and closes any established session
    /** does not perform any I/O

        @return 0 for OK, -1 if an exception was raised
    */
    DLLLOCAL int checkConnectPreconditionsUnlocked(int timeout_ms, ExceptionSink* xsink);

    //! validates the configuration and establishes the libssh2 session before the handshake
    /** does not perform any I/O on the SSH socket

        @return 0 for OK, -1 if an exception was raised
    */
    DLLLOCAL int prepareSessionUnlocked(int timeout_ms, ExceptionSink* xsink);

    //! verifies the server's host key according to the configured policy
    /** performs no I/O on the SSH socket; may call %Qore code if a host key store is configured

        @return 0 for OK, -1 if an exception was raised (the connection is closed in this case)
    */
    DLLLOCAL int verifyHostKeyUnlocked(int timeout_ms, ExceptionSink* xsink, bool require_known = false);

    //! builds the ordered list of authentication attempts to make
    /** this is the single definition of authentication policy and ordering used by both the
        blocking connect path and the non-blocking poll operation

        @param userauthlist the authentication method list advertised by the server (may be null)
        @param plan the plan to fill in
    */
    DLLLOCAL void buildAuthPlanUnlocked(const char* userauthlist, ssh2_auth_plan_t& plan);

    //! returns True if the server advertised public key authentication in the last connect attempt
    DLLLOCAL bool publicKeyAuthAvailableUnlocked() const {
        return auth_methods.find("publickey") != std::string::npos;
    }

    //! appends an in-memory public key authentication attempt to the plan if the build supports it
    DLLLOCAL void addMemoryKeyAttemptUnlocked(const char* pub, size_t pub_len, const char* priv, size_t priv_len,
        ssh2_auth_plan_t& plan) const;

    //! enforces sandboxing restrictions for the given authentication attempt
    /** @return 0 for OK, -1 if an exception was raised (the connection is closed in this case)
    */
    DLLLOCAL int checkAuthAttemptAccessUnlocked(const Ssh2AuthAttempt& attempt, int timeout_ms, ExceptionSink* xsink);

    //! makes a single non-blocking libssh2 authentication call for the given attempt
    /** only valid for attempts that map to a single libssh2 call (i.e. not \c AGENT or
        \c PROVIDER)

        @return the libssh2 return code; \c LIBSSH2_ERROR_EAGAIN means that the call must be
        repeated when the socket is ready
    */
    DLLLOCAL int authCallUnlocked(const Ssh2AuthAttempt& attempt);

    //! records the authentication method used after a successful attempt
    DLLLOCAL void setAuthenticatedWithUnlocked(const Ssh2AuthAttempt& attempt) {
        sshauthenticatedwith = attempt.getAuthenticatedWith();
    }

    //! executes a single authentication attempt, blocking on the socket as needed
    /** @return 0 for OK (\a loggedin indicates success), -1 if an exception was raised
    */
    DLLLOCAL int runAuthAttemptUnlocked(const Ssh2AuthAttempt& attempt, int timeout_ms, bool& loggedin,
        ExceptionSink* xsink);

    //! retrieves the client identity provider's candidate list; performs no I/O on the SSH socket
    /** @return the candidate list; nullptr if an exception was raised
    */
    DLLLOCAL QoreListNode* getProviderCandidatesUnlocked(int timeout_ms, ExceptionSink* xsink);

    //! converts one client identity provider candidate into concrete authentication attempts
    /** may call %Qore code; performs no I/O on the SSH socket

        @param candidates the candidate list returned by getProviderCandidatesUnlocked()
        @param index the index of the candidate to resolve
        @param plan the plan to append to
        @return 0 for OK, -1 if an exception was raised
    */
    DLLLOCAL int resolveProviderCandidateUnlocked(const QoreListNode* candidates, size_t index, int timeout_ms,
        ssh2_auth_plan_t& plan, ExceptionSink* xsink);

    //! applies post-authentication session settings
    DLLLOCAL void finishConnectUnlocked();

    DLLLOCAL QoreHashNode* makeProviderContext(const char* purpose, int timeout_ms, ExceptionSink* xsink) const;
    DLLLOCAL QoreHashNode* makeObservedHostKeyInfo(const char* hostkey, size_t hostkey_len, int hostkey_type,
        ExceptionSink* xsink) const;
    DLLLOCAL int verifyHostKeyWithStore(QoreObject* store, const char* hostkey, size_t hostkey_len, int hostkey_type,
        int timeout_ms, ExceptionSink* xsink, bool require_known, bool pinned);

    //! checks the server's host key against the expected host key of this object
    /** @param digest the raw SHA256 digest of the server's host key blob; empty if it could not be computed
        @param type_name the SSH name of the type of the server's host key

        @return 0 if the key is the expected one, -1 if an exception was raised (the caller closes the connection)
    */
    DLLLOCAL int checkExpectedHostKeyUnlocked(const std::string& digest, const char* type_name,
        ExceptionSink* xsink) const;

    //! checks the server's host key against a host key pin; called with the lock held
    /** @param pin the pin: the SHA256 digest in lowercase hex
        @param digest the raw SHA256 digest of the server's host key, empty if it could not be computed
        @param type_name the type of the server's host key, for the error

        @return 0 if the key matches, -1 if it does not or cannot be checked (an exception was raised)
    */
    DLLLOCAL int checkHostKeyPinUnlocked(const std::string& pin, const std::string& digest, const char* type_name,
        ExceptionSink* xsink) const;

    //! raises SSH2-HOSTKEY-MISMATCH with a Ssh2HostKeyMismatchInfo hash describing the presented key
    DLLLOCAL void raiseHostKeyMismatchUnlocked(ExceptionSink* xsink, const char* source, const std::string& digest,
        const char* type_name, QoreStringNode* desc) const;
    DLLLOCAL int tryAgentAuth(int timeout_ms, bool& loggedin, ExceptionSink* xsink);
    DLLLOCAL int tryProviderAuth(int timeout_ms, bool& loggedin, ExceptionSink* xsink);
    DLLLOCAL void channelDeletedUnlocked(SSH2Channel *channel) {
#ifdef DEBUG
        int rc =
#endif
        channel_set.erase(channel);
        assert(rc);
    }

    // the following functions are unlocked so are protected
    DLLLOCAL const char *getHost();
    DLLLOCAL const uint32_t getPort();
    DLLLOCAL const char *getUser();
    DLLLOCAL const char *getPassword();
    DLLLOCAL const char *getKeyPriv();
    DLLLOCAL const char *getKeyPub();
    DLLLOCAL const char *getAuthenticatedWith();

    DLLLOCAL QoreStringNode *fingerprintUnlocked();

    DLLLOCAL const char *getSessionErrUnlocked() {
        assert(ssh_session);
        char* msg = 0;
        libssh2_session_last_error(ssh_session, &msg, 0, 0);
        assert(msg);
        return msg;
    }

    DLLLOCAL void doSessionErrUnlocked(ExceptionSink* xsink) {
        xsink->raiseException(SSH2_ERROR, "libssh2 returned error %d: %s", libssh2_session_last_errno(ssh_session), getSessionErrUnlocked());
    }

    DLLLOCAL void doSessionErrUnlocked(ExceptionSink* xsink, const char *fmt, ...) {
        va_list args;
        QoreStringNode *desc = new QoreStringNode;

        while (true) {
            va_start(args, fmt);
            int rc = desc->vsprintf(fmt, args);
            va_end(args);
            if (!rc)
                break;
        }

        desc->sprintf(": libssh2 returned error %d: %s", libssh2_session_last_errno(ssh_session), getSessionErrUnlocked());

        xsink->raiseException(SSH2_ERROR, desc);
    }
    DLLLOCAL void setBlockingUnlocked(bool block) {
        if (ssh_session)
            libssh2_session_set_blocking(ssh_session, (int)block);
    }

    //! waits for the socket; closes the connection and raises an exception if the server does not answer in time
    /** The timeout is the time that the server has for its next answer.  A connection that did not give one in time is
        lost: it is shut down before anything is closed, so that libssh2 releases its handles, channels and session
        without waiting for the server again, and the caller returns within one timeout after the last answer.

        @param toerr the code of the exception for a timeout
        @param err the code of the exception for an error of the wait
        @param m the method for the exception's description
        @param in_disconnect the caller closes something: the connection is shut down, and the caller frees the rest
        @param adh the operation whose handle must be closed before the connection

        @return 0 if the socket is ready, -1 if not (the connection has been shut down)
    */
    DLLLOCAL int waitSocketUnlocked(ExceptionSink* xsink, const char* toerr, const char* err, const char* m,
            int timeout_ms = DEFAULT_TIMEOUT_MS, bool in_disconnect = false,
            AbstractDisconnectionHelper* adh = nullptr) {
        // check for I/O interrupt before waiting (skip during disconnect to ensure cleanup)
        if (!in_disconnect && xsink && qore_check_cancel(xsink, m)) {
            closeLostConnectionUnlocked(timeout_ms, adh, xsink);
            return -1;
        }

        int rc = waitSocketUnlocked(timeout_ms);
        if (rc > 0) {
            return 0;
        }
        int wait_errno = errno;
        // asyncIoWait reports cancellation as a failed wait and discards its private
        // exception. Preserve the pending cancellation and its reason for this caller.
        if (in_disconnect || !xsink || !qore_check_cancel(xsink, m)) {
            if (xsink) {
                if (!rc) {
                    xsink->raiseException(toerr, "network timeout after %dms in %s(); closing connection", timeout_ms,
                        m);
                } else {
                    xsink->raiseErrnoException(err, wait_errno, "error waiting for network (timeout: %dms) in %s(); "
                        "closing connection", timeout_ms, m);
                }
            }
        }
        if (in_disconnect) {
            shutdownTransportUnlocked();
        } else {
            closeLostConnectionUnlocked(timeout_ms, adh, xsink);
        }
        return -1;
    }

    //! closes a connection on which the server does not answer any more, without waiting for it
    /** @param timeout_ms the timeout of the operation; no wait uses it up, as the socket is shut down first
        @param adh the operation whose handle must be closed before the connection
    */
    DLLLOCAL void closeLostConnectionUnlocked(int timeout_ms, AbstractDisconnectionHelper* adh,
            ExceptionSink* xsink) {
        shutdownTransportUnlocked();
        disconnectUnlocked(true, timeout_ms, adh, xsink);
    }

    //! calls a libssh2 function that frees something until it is done
    /** It is called in non-blocking mode: in blocking mode, libssh2 waits for the server without a limit.  If the
        server does not answer in time, the connection is shut down, and libssh2 frees the object without it.

        @param release the call; it returns LIBSSH2_ERROR_EAGAIN if it has to be repeated
        @param timeout_ms the time that the server has for each answer
    */
    template <typename F>
    DLLLOCAL void releaseUnlocked(F release, int timeout_ms) {
        const bool blocking = ssh_session && libssh2_session_get_blocking(ssh_session);
        setBlockingUnlocked(false);
        while (mustRepeatUnlocked(release())) {
            if (waitSocketUnlocked(timeout_ms) <= 0) {
                shutdownTransportUnlocked();
            }
        }
        setBlockingUnlocked(blocking);
    }

    DLLLOCAL int waitSocketUnlocked(int timeout_ms) const {
        return waitSocketUnlocked(libssh2_session_block_directions(ssh_session), timeout_ms);
    }

    DLLLOCAL int waitSocketUnlocked(int dir, int timeout_ms) const {
        return socket.asyncIoWait(timeout_ms, dir & LIBSSH2_SESSION_BLOCK_INBOUND, dir & LIBSSH2_SESSION_BLOCK_OUTBOUND);
    }

    DLLLOCAL QoreObject *registerChannelUnlocked(LIBSSH2_CHANNEL *channel);
    DLLLOCAL SSH2Channel *registerChannelUnlockedRaw(LIBSSH2_CHANNEL *channel);

    //! closes the connection and everything that uses it
    /** @param timeout_ms the time that the server has for each answer; there is no default, so that every caller gives
        the limit of its own call
    */
    DLLLOCAL virtual int disconnectUnlocked(bool force, int timeout_ms, AbstractDisconnectionHelper* adh = nullptr,
        ExceptionSink* xsink = nullptr);

    //! opens an SCP channel to retrieve a file; returns the registered channel or nullptr if an exception was raised
    DLLLOCAL SSH2Channel* scpGetChannel(ExceptionSink *xsink, const char *path, int timeout_ms = -1,
        QoreHashNode *statinfo = 0, int64* size = nullptr);
    //! opens an SCP channel to send a file; returns the registered channel or nullptr if an exception was raised
    DLLLOCAL SSH2Channel* scpPutChannel(ExceptionSink *xsink, const char *path, size_t size, int mode = 0644, long mtime = 0, long atime = 0, int timeout_ms = -1);

    // to ensure thread-safe operations
    mutable QoreThreadLock m;
    LIBSSH2_SESSION* ssh_session;

public:
    DLLLOCAL SSH2Client(const char*, const uint32_t);
    DLLLOCAL SSH2Client(QoreURL &url, const uint32_t = 0);
    DLLLOCAL int setUser(const char *);
    DLLLOCAL int setPassword(const char *);
    DLLLOCAL int setKeys(const char *, const char *, ExceptionSink* xsink);
    DLLLOCAL QoreStringNode *fingerprint();

    DLLLOCAL void getHostLocked(QoreString& str) {
        AutoLocker al(m);
        str.concat(sshhost);
    }

    DLLLOCAL const uint32_t getPortLocked() {
        AutoLocker al(m);
        return getPort();
    }

    DLLLOCAL void getUserLocked(QoreString& str) {
        AutoLocker al(m);
        str.concat(sshuser);
    }

    DLLLOCAL void getPasswordLocked(QoreString& str) {
        AutoLocker al(m);
        str.concat(sshpass);
    }

    DLLLOCAL void getKeyPrivLocked(QoreString& str) {
        AutoLocker al(m);
        str.concat(sshkeys_priv);
    }

    DLLLOCAL void getKeyPubLocked(QoreString& str) {
        AutoLocker al(m);
        str.concat(sshkeys_pub);
    }

    DLLLOCAL void getAuthenticatedWithLocked(QoreString& str) {
        AutoLocker al(m);
        if (sshauthenticatedwith) {
            str.concat(sshauthenticatedwith);
        }
    }

    DLLLOCAL virtual int connect(int timeout_ms, ExceptionSink *xsink) {
        return sshConnect(timeout_ms, xsink);
    }

    DLLLOCAL int disconnect(bool force = false, int timeout_ms = DEFAULT_TIMEOUT_MS, ExceptionSink *xsink = 0) {
        AutoLocker al(m);
        if (checkPollOpUnlocked("SSH2Base::disconnect", xsink)) {
            return -1;
        }
        if (connect_in_progress) {
            xsink && xsink->raiseException("SSH2-CONNECT-IN-PROGRESS",
                "cannot disconnect while SSH2Base::connect() is in progress");
            return -1;
        }

        return disconnectUnlocked(force, timeout_ms, 0, xsink);
    }

    DLLLOCAL int sshConnect(int timeout_ms, ExceptionSink *xsink);

    DLLLOCAL int sshConnected();

    //! Returns the file descriptor of the underlying socket or -1 if not connected
    /** The async I/O controller calls this on its I/O thread, so the object's lock is not taken: a blocking
        operation can hold it while it waits for the controller
    */
    DLLLOCAL virtual int getPollableDescriptor() const override {
        return socket.getDescriptorForLibrary();
    }

    //! Keeps the descriptor of the connection open while the async I/O controller has it registered
    /** While the hold exists, a disconnect or close from any thread shuts the descriptor down, which wakes the
        operations waiting on it, and the descriptor is closed when the last hold is released, so its number cannot
        be given to another file or socket while the controller waits on it

        @return 0 if the hold was taken, -1 if \a fd is no longer the connection's descriptor
    */
    DLLLOCAL virtual int holdPollableDescriptor(int fd, std::shared_ptr<void>& hold) const override {
        return socket.holdDescriptor(fd, hold);
    }

    //! Closes the connection's socket; called by the async I/O controller, also on its I/O thread
    /** The object's lock is not taken, and no SSH message is sent: the socket is closed for its users at once and
        its descriptor shut down, so that any operation using the connection fails; the libssh2 session is freed by
        the next operation on the object, by SSH2Base::disconnect(), or when the object is destroyed, and the
        descriptor is closed then
    */
    DLLLOCAL virtual void closeIo(ExceptionSink* xsink) override {
        socket.close();
    }

    DLLLOCAL QoreHashNode *sshInfo(const TypedHashDecl* hashdecl, ExceptionSink* xsink);
    DLLLOCAL QoreHashNode *sshInfoIntern(const TypedHashDecl* hashdecl, ExceptionSink* xsink);

    DLLLOCAL QoreObject *openSessionChannel(ExceptionSink *xsink, int timeout_ms = -1);
    DLLLOCAL QoreObject *openDirectTcpipChannel(ExceptionSink *xsink, const char *host, int port, const char *shost = "127.0.0.1", int sport = 22, int timeout_ms = -1);
#ifdef HAVE_LIBSSH2_CHANNEL_DIRECT_STREAMLOCAL
    DLLLOCAL QoreObject *openDirectStreamLocalChannel(ExceptionSink *xsink, const char *socket_path, const char *shost = "127.0.0.1", int sport = 22, int timeout_ms = -1);
#endif
    DLLLOCAL QoreObject *scpGet(ExceptionSink *xsink, const char *path, int timeout_ms = -1, QoreHashNode *statinfo = 0);
    DLLLOCAL void scpGet(ExceptionSink *xsink, const char *path, OutputStream *os, int timeout_ms = -1);
    DLLLOCAL QoreObject *scpPut(ExceptionSink *xsink, const char *path, size_t size, int mode = 0644, long mtime = 0, long atime = 0, int timeout_ms = -1);
    DLLLOCAL void scpPut(ExceptionSink *xsink, const char *path, InputStream *is, size_t size, int mode = 0644, long mtime = 0, long atime = 0, int timeout_ms = -1);

    DLLLOCAL int setKnownHostsFile(const char* path, ExceptionSink* xsink);

    DLLLOCAL void getKnownHostsFileLocked(QoreString& str) {
        AutoLocker al(m);
        str.concat(known_hosts_file);
    }

    DLLLOCAL int setVerifyHostKey(bool verify, ExceptionSink* xsink) {
        AutoLocker al(m);
        if (sshSessionActiveUnlocked()) {
            xsink->raiseException(SSH2_CONNECTED,
                "usage of SSH2Base::setVerifyHostKey() is not allowed when connected or connecting");
            return -1;
        }
        verify_host_key = verify;
        return 0;
    }

    DLLLOCAL bool getVerifyHostKey() const {
        AutoLocker al(m);
        return verify_host_key;
    }

    DLLLOCAL int setHostKeyPolicy(int policy, ExceptionSink* xsink) {
        AutoLocker al(m);
        if (connect_in_progress) {
            xsink->raiseException(SSH2_CONNECTED,
                "usage of SSH2Base::setHostKeyPolicy() is not allowed while connecting");
            return -1;
        }
        if (policy != SSH2_HOSTKEY_REJECT && policy != SSH2_HOSTKEY_TOFU
            && policy != SSH2_HOSTKEY_TOFU_SESSION) {
            xsink->raiseException("SSH2-HOSTKEY-POLICY-ERROR",
                "invalid host key policy %d; expected SSH2_HOSTKEY_REJECT (%d), SSH2_HOSTKEY_TOFU "
                "(%d), or SSH2_HOSTKEY_TOFU_SESSION (%d)", policy, SSH2_HOSTKEY_REJECT,
                SSH2_HOSTKEY_TOFU, SSH2_HOSTKEY_TOFU_SESSION);
            return -1;
        }
        host_key_policy = policy;
        return 0;
    }

    DLLLOCAL int getHostKeyPolicy() const {
        AutoLocker al(m);
        return host_key_policy;
    }

    //! sets or clears (\a expected = nullptr) the expected host key; returns 0 for OK, -1 if an exception was raised
    DLLLOCAL int setExpectedHostKey(const QoreString* expected, ExceptionSink* xsink);
    //! returns the expected host key in the form accepted by setExpectedHostKey(), or nullptr if none is set
    DLLLOCAL QoreStringNode* getExpectedHostKey() const;
    //! sets or clears (\a pin = nullptr) the host key pin; returns 0 for OK, -1 if an exception was raised
    DLLLOCAL int setHostKeyPin(const QoreString* pin, ExceptionSink* xsink);
    //! returns the host key pin, or nullptr if none is set
    DLLLOCAL QoreStringNode* getHostKeyPin() const;
    //! returns a Ssh2HostKeyFingerprintInfo hash for the host key of the current or last connection, or nullptr
    DLLLOCAL QoreHashNode* getHostKeyInfo(ExceptionSink* xsink) const;
    //! returns the SHA256 fingerprint of the host key of the current or last connection, or nullptr
    DLLLOCAL QoreStringNode* getHostKeyFingerprint() const;

    DLLLOCAL QoreHashNode* getHostKeyLocked(ExceptionSink* xsink);
    DLLLOCAL int addKnownHostLocked(const char* host, int port, ExceptionSink* xsink);

    DLLLOCAL int setClientIdentityProvider(QoreObject* provider, ExceptionSink* xsink) {
        AutoLocker al(m);
        if (sshSessionActiveUnlocked()) {
            xsink->raiseException(SSH2_CONNECTED,
                "usage of SSH2Base::setClientIdentityProvider() is not allowed when connected or connecting");
            return -1;
        }
        QoreObject* old = client_identity_provider;
        client_identity_provider = provider ? provider->objectRefSelf() : nullptr;
        if (old) {
            old->deref(xsink);
        }
        return 0;
    }

    DLLLOCAL QoreObject* getClientIdentityProvider() const {
        AutoLocker al(m);
        return client_identity_provider ? client_identity_provider->objectRefSelf() : nullptr;
    }

    DLLLOCAL int setHostKeyStore(QoreObject* store, ExceptionSink* xsink) {
        AutoLocker al(m);
        if (sshSessionActiveUnlocked()) {
            xsink->raiseException(SSH2_CONNECTED,
                "usage of SSH2Base::setHostKeyStore() is not allowed when connected or connecting");
            return -1;
        }
        QoreObject* old = host_key_store;
        host_key_store = store ? store->objectRefSelf() : nullptr;
        if (old) {
            old->deref(xsink);
        }
        return 0;
    }

    DLLLOCAL QoreObject* getHostKeyStore() const {
        AutoLocker al(m);
        return host_key_store ? host_key_store->objectRefSelf() : nullptr;
    }

    DLLLOCAL int setClientAuthOrder(int order, ExceptionSink* xsink) {
        AutoLocker al(m);
        if (connect_in_progress) {
            xsink->raiseException(SSH2_CONNECTED,
                "usage of SSH2Base::setClientAuthOrder() is not allowed while connecting");
            return -1;
        }
        if (order != SSH2_CLIENT_AUTH_EXPLICIT_FIRST && order != SSH2_CLIENT_AUTH_PROVIDER_FIRST) {
            xsink->raiseException("SSH2-CLIENT-AUTH-ORDER-ERROR",
                "invalid client auth order %d; expected SSH2_CLIENT_AUTH_EXPLICIT_FIRST (%d) "
                "or SSH2_CLIENT_AUTH_PROVIDER_FIRST (%d)", order, SSH2_CLIENT_AUTH_EXPLICIT_FIRST,
                SSH2_CLIENT_AUTH_PROVIDER_FIRST);
            return -1;
        }
        client_auth_order = order;
        return 0;
    }

    DLLLOCAL int getClientAuthOrder() const {
        AutoLocker al(m);
        return client_auth_order;
    }

    DLLLOCAL int setClientIdentityFallbackPolicy(int policy, ExceptionSink* xsink) {
        AutoLocker al(m);
        if (connect_in_progress) {
            xsink->raiseException(SSH2_CONNECTED,
                "usage of SSH2Base::setClientIdentityFallbackPolicy() is not allowed while connecting");
            return -1;
        }
        if (policy != SSH2_CLIENT_ID_FALLBACK_DISABLED && policy != SSH2_CLIENT_ID_FALLBACK_AGENT
            && policy != SSH2_CLIENT_ID_FALLBACK_DEFAULT_KEYS
            && policy != SSH2_CLIENT_ID_FALLBACK_AGENT_AND_DEFAULT_KEYS) {
            xsink->raiseException("SSH2-CLIENT-IDENTITY-FALLBACK-POLICY-ERROR",
                "invalid client identity fallback policy %d; expected "
                "SSH2_CLIENT_ID_FALLBACK_DISABLED (%d), SSH2_CLIENT_ID_FALLBACK_AGENT (%d), "
                "SSH2_CLIENT_ID_FALLBACK_DEFAULT_KEYS (%d), or "
                "SSH2_CLIENT_ID_FALLBACK_AGENT_AND_DEFAULT_KEYS (%d)", policy,
                SSH2_CLIENT_ID_FALLBACK_DISABLED, SSH2_CLIENT_ID_FALLBACK_AGENT,
                SSH2_CLIENT_ID_FALLBACK_DEFAULT_KEYS, SSH2_CLIENT_ID_FALLBACK_AGENT_AND_DEFAULT_KEYS);
            return -1;
        }
        client_identity_fallback_policy = policy;
        return 0;
    }

    DLLLOCAL int getClientIdentityFallbackPolicy() const {
        AutoLocker al(m);
        return client_identity_fallback_policy;
    }

    DLLLOCAL int setMethodPreference(int method_type, const char* prefs, ExceptionSink* xsink);
    DLLLOCAL QoreListNode* getSupportedAlgorithms(int method_type, ExceptionSink* xsink);
    DLLLOCAL int setBanner(const char* banner, ExceptionSink* xsink);
    DLLLOCAL QoreStringNode* getBannerLocked(ExceptionSink* xsink);
    DLLLOCAL int setTraceLevelLocked(int bitmask, ExceptionSink* xsink);

#ifdef HAVE_LIBSSH2_FORWARD_LISTEN
    DLLLOCAL QoreObject* forwardListen(ExceptionSink* xsink, const char* host, int port, int queue_maxsize = 1, int timeout_ms = -1);
    DLLLOCAL void listenerDeletedUnlocked(SSH2Listener* listener) {
        listener_set.erase(listener);
    }
#endif

    DLLLOCAL int setKeysFromData(const BinaryNode* priv_key, const BinaryNode* pub_key, const char* passphrase, ExceptionSink* xsink) {
        AutoLocker al(m);
        if (sshSessionActiveUnlocked()) {
            xsink->raiseException(SSH2_CONNECTED,
                "usage of SSH2Base::setKeysFromData() is not allowed when connected or connecting");
            return -1;
        }
        sshkeys_priv_data.assign((const char*)priv_key->getPtr(), priv_key->size());
        if (pub_key) {
            sshkeys_pub_data.assign((const char*)pub_key->getPtr(), pub_key->size());
        } else {
            sshkeys_pub_data.clear();
        }
        if (passphrase) {
            sshkeys_passphrase = passphrase;
        } else {
            sshkeys_passphrase.clear();
        }
        explicit_key_data = true;
        return 0;
    }

    DLLLOCAL int setUseAgent(bool enable, ExceptionSink* xsink) {
        AutoLocker al(m);
        if (sshSessionActiveUnlocked()) {
            xsink->raiseException(SSH2_CONNECTED,
                "usage of SSH2Base::setUseAgent() is not allowed when connected or connecting");
            return -1;
        }
        use_agent = enable;
        return 0;
    }

    DLLLOCAL bool getUseAgent() const {
        AutoLocker al(m);
        return use_agent;
    }

    //! sets whether the client can log in as the user running the process; returns -1 if an exception was raised
    DLLLOCAL int setProcessLogin(bool enable, ExceptionSink* xsink);

    DLLLOCAL bool getProcessLogin() const {
        AutoLocker al(m);
        return process_login;
    }

    DLLLOCAL int setKeepalive(int interval, ExceptionSink* xsink) {
        AutoLocker al(m);
        if (sshSessionActiveUnlocked()) {
            xsink->raiseException(SSH2_CONNECTED,
                "usage of SSH2Base::setKeepalive() is not allowed when connected or connecting");
            return -1;
        }
        keepalive_interval = interval;
        return 0;
    }

    DLLLOCAL int getKeepalive() const {
        AutoLocker al(m);
        return keepalive_interval;
    }

    DLLLOCAL void clearWarningQueue(ExceptionSink* xsink);
    DLLLOCAL void setWarningQueue(ExceptionSink* xsink, int64 warning_ms, int64 warning_bs, Queue* wq, QoreValue arg, int64 min_ms = 1000);
    DLLLOCAL QoreHashNode* getUsageInfo() const;
    DLLLOCAL void clearStats();
};

//! sets the session to non-blocking mode and restores the mode that it had
/** A poll operation on the same client keeps the session in non-blocking mode between its steps
*/
class BlockingHelper {
protected:
    SSH2Client* client;
    //! the mode of the session before; a session that is created meanwhile gets blocking mode
    const bool blocking;

public:
    DLLLOCAL BlockingHelper(SSH2Client* n_client) : client(n_client),
        blocking(!client->ssh_session || libssh2_session_get_blocking(client->ssh_session)) {
        client->setBlockingUnlocked(false);
    }
    DLLLOCAL ~BlockingHelper() {
        client->setBlockingUnlocked(blocking);
    }
};

#endif // _QORE_SSH2CLIENT_H
