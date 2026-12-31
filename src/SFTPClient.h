/* -*- mode: c++; indent-tabs-mode: nil -*- */
/*
    SFTPClient.h

    libssh2 SFTP client integration in Qore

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

#ifndef _QORE_SFTPCLIENT_H

#define _QORE_SFTPCLIENT_H

#include "ssh2-module.h"
#include "SSH2Client.h"

#include <qore/Qore.h>
#include <qore/BinaryNode.h>

#include <time.h>
#include <stdarg.h>

#include <algorithm>
#include <atomic>
#include <string>
#include <vector>

DLLLOCAL QoreClass* initSFTPClientClass(QoreNamespace& ns);
DLLLOCAL extern qore_classid_t CID_SFTP_CLIENT;

//! Returns true if this build can run the verified SFTP exchange for the given endpoint profile
DLLLOCAL bool ssh2_sftp_exchange_profile_supported(const std::string& profile);

// the mask for user/group/other permissions
#define SFTP_UGOMASK ((unsigned long)(LIBSSH2_SFTP_S_IRWXU | LIBSSH2_SFTP_S_IRWXG | LIBSSH2_SFTP_S_IRWXO))

// SFTP blocksize
#define SFTP_BLOCK 16384

class SFTPClient;

class QSftpHelper : public AbstractDisconnectionHelper {
private:
    LIBSSH2_SFTP_HANDLE* sftp_handle = nullptr;
    SFTPClient* client;
    const char* errstr;
    const char* meth;
    int timeout_ms;
    ExceptionSink* xsink;

    DLLLOCAL int closeIntern(ExceptionSink* close_xsink);
    DLLLOCAL int closeIntern() {
        return closeIntern(xsink);
    }

    //! returns true and raises an exception if the server ended the SFTP service, so that no answer can come
    DLLLOCAL bool serverClosedChannel();

public:
    DLLLOCAL QSftpHelper(SFTPClient* c, const char* e, const char* m, int to, ExceptionSink* xs) :
        client(c), errstr(e), meth(m), timeout_ms(to), xsink(xs) {
        assert(xsink);
    }

    DLLLOCAL ~QSftpHelper() {
        if (sftp_handle)
            closeIntern();
    }

    DLLLOCAL int waitSocket();

    DLLLOCAL operator bool() const {
        return (bool)sftp_handle;
    }

    DLLLOCAL LIBSSH2_SFTP_HANDLE* operator*() const {
        return sftp_handle;
    }

    DLLLOCAL void assign(LIBSSH2_SFTP_HANDLE* h) {
        assert(!sftp_handle);
        sftp_handle = h;
    }

    DLLLOCAL void tryClose() {
        if (sftp_handle)
            closeIntern();
    }

    DLLLOCAL int close() {
        return closeIntern();
    }

    //! Closes the handle for a disconnect while the transfer's stream callback runs in another call
    /** The transfer's thread may be in its stream's code with the transfer's exception sink, so nothing here
        touches that sink: an error of this close is reported to no one, and the transfer reports its own error when
        its stream returns.  The close is made in non-blocking mode and waits at most the disconnect's timeout; if it
        times out, the transport is shut down, so that libssh2 releases the handle, and the disconnect goes on.

        @param disconnect_timeout_ms the timeout of the disconnect in milliseconds
    */
    DLLLOCAL void closeForDisconnect(int disconnect_timeout_ms);

    DLLLOCAL void err(const char* fmt, ...);

    //! raises an exception reporting error codes captured earlier instead of the live session state
    /** libssh2's session and SFTP error codes are session-global and are overwritten by the next
        request, so an operation that issues a further request before reporting its failure must
        capture them first

        @param session_err the \c libssh2_session_last_errno() value captured for the failed operation
        @param sftp_err the \c libssh2_sftp_last_error() value captured for the failed operation
    */
    DLLLOCAL void err(int session_err, unsigned long sftp_err, const char* fmt, ...);

    DLLLOCAL virtual void preDisconnect() override {
        if (sftp_handle)
            closeIntern();
    }
};

class SFTPClient : public SSH2Client {
    //! the limit in bytes of a file read into memory; 0 means no limit
    std::atomic<int64> max_response_body_size{0};

    friend class QSftpHelper;
    friend class SftpExchange;
    friend class SftpHardLink;
    // Protected by m: the handles of the operations whose stream callbacks run with m released (get(), put() and
    // the upload of an exchange).  A callback, or another thread while it runs, can disconnect the session: a
    // disconnect closes these handles while the session is still there, and each operation fails when its callback
    // returns.  While any handle here is still open, other SFTP operations and connect() on the client are refused
    // at once with SFTP-EXCHANGE-BUSY, and isAlive()/isAliveEx() send no request.  An exchange and a poll operation
    // are refused while any callback runs, even after a disconnect.
    std::vector<QSftpHelper*> stream_callbacks;

    //! Monotonic counter raised at each shutdown, and at each start by connect() (protected by m)
    uint64_t sftp_session_gen = 0;

    //! the poll operation that uses the session, if any; it releases what it has of the session before it is freed
    SftpPollOperationPriv* poll_op = nullptr;

    //! Registers the handle of an operation for the time its stream callback runs with m released
    /** m is held when it is created and when it is destroyed: declare it before the AutoUnlocker.
    */
    class StreamCallbackHelper {
    public:
        DLLLOCAL StreamCallbackHelper(SFTPClient& c, QSftpHelper& h) : client(c), handle(h) {
            client.stream_callbacks.push_back(&handle);
        }

        DLLLOCAL ~StreamCallbackHelper() {
            auto i = std::find(client.stream_callbacks.begin(), client.stream_callbacks.end(), &handle);
            assert(i != client.stream_callbacks.end());
            client.stream_callbacks.erase(i);
        }

    private:
        SFTPClient& client;
        QSftpHelper& handle;
    };

    //! Returns true if a transfer stream callback still holds an open SFTP handle on the session
    DLLLOCAL bool hasActiveStreamCallbackUnlocked() const {
        for (const QSftpHelper* h : stream_callbacks) {
            if (*h) {
                return true;
            }
        }
        return false;
    }

    //! Raises \c SFTP-EXCHANGE-BUSY if a transfer stream callback still owns the session
    /** @return 0 for OK, -1 if an exception was raised
    */
    DLLLOCAL int checkStreamCallbackUnlocked(const char* meth, ExceptionSink* xsink) const {
        if (hasActiveStreamCallbackUnlocked()) {
            xsink && xsink->raiseException("SFTP-EXCHANGE-BUSY",
                "cannot call %s() while a stream callback owns this client", meth);
            return -1;
        }
        return 0;
    }

    //! Raises an exception if a poll operation or an active transfer stream callback owns the session
    /** @return 0 for OK, -1 if an exception was raised
    */
    DLLLOCAL int checkBusyUnlocked(const char* meth, ExceptionSink* xsink) const {
        return checkPollOpUnlocked(meth, xsink) || checkStreamCallbackUnlocked(meth, xsink) ? -1 : 0;
    }
    friend class SftpPollOperationPriv;

protected:
    DLLLOCAL virtual ~SFTPClient();
    DLLLOCAL virtual void deref(ExceptionSink*) override;

    //! makes a connection if there is none or if the server has closed it; refused while a poll operation or an active transfer stream callback owns the session
    /** @param meth the name of the method that is called, for the error
        @param timeout_ms the time that the server has for each answer
        @param xsink for the exception

        @return 0 for a connection that answers, -1 if an exception was raised; a connection on which the server does not
        answer in time is closed and raises \c SFTPCLIENT-TIMEOUT: the next call makes a new one
    */
    DLLLOCAL int sftpEnsureConnectedUnlocked(const char* meth, int timeout_ms, ExceptionSink* xsink);

    //! returns true if the server has closed the connection's socket or it has an error; reads and waits for nothing
    DLLLOCAL bool socketClosedByServerUnlocked() const;

    //! returns true if the server ended the SFTP service while the connection can still be there
    /** libssh2 asks to wait for an answer in this case, although none can come */
    DLLLOCAL bool serverClosedSftpUnlocked() const {
        return sftp_session && libssh2_channel_eof(libssh2_sftp_get_channel(sftp_session));
    }

    enum class ExchangePeerStatus { Ready, Unsupported, Failed };
    DLLLOCAL ExchangePeerStatus prepareExchangeUnlocked(const std::string& profile, const std::string& pin,
        int timeout, std::string& fingerprint, ExceptionSink& err);
    DLLLOCAL QoreListNode* sftpListFullUnlocked(const char* path, int timeout_ms, int64 max_entries,
        ExceptionSink* xsink);
    DLLLOCAL QoreStringNode* sftpPathUnlocked();
    DLLLOCAL int sftpConnectUnlocked(int timeout_ms, ExceptionSink* xsink,
        const std::function<bool()>& check_peer = {}, bool require_known = false);

    DLLLOCAL void doSessionErrUnlocked(ExceptionSink* xsink, QoreStringNode* desc);
    DLLLOCAL void doSessionErrUnlocked(ExceptionSink* xsink, QoreStringNode* desc, int err,
            unsigned long serr, const char* err_msg = nullptr);
    DLLLOCAL void doShutdown(int timeout_ms, ExceptionSink* xsink = nullptr);

    //! returns true if \a link_path is a symbolic link on the server resolving to \a target
    /** used to establish out of band whether an \c SSH_FXP_SYMLINK request succeeded; see
        SFTPClient::sftpSymlink()

        @note must be called with the lock held, with the session in non-blocking mode, and only
        from an error path: it issues an SFTP request and therefore overwrites the session's error
        state
    */
    DLLLOCAL bool sftpSymlinkResolvesUnlocked(const std::string& link_path, const std::string& target,
            QSftpHelper& qh);

    //! Opens \a file for upload, trying exclusive create first to track whether this call created the file
    DLLLOCAL bool sftpOpenForUploadUnlocked(QSftpHelper& qh, const std::string& file, int mode,
            const char* op_label, bool& created_file);

    //! Removes a partial remote file created by this upload call on failure, keeping the first exception in \a xsink
    DLLLOCAL void sftpCleanupPartialUploadUnlocked(QSftpHelper& qh, const std::string& file, bool created_file,
            uint64_t upload_session_gen, int timeout_ms, ExceptionSink* xsink);

    DLLLOCAL virtual int disconnectUnlocked(bool force, int timeout_ms,
        AbstractDisconnectionHelper* adh = nullptr, ExceptionSink* xsink = nullptr) override;
    DLLLOCAL bool sftpIsAliveUnlocked(int timeout_ms, ExceptionSink* xsink);

public:
    // session props
    std::string sftppath;

    LIBSSH2_SFTP* sftp_session;

    DLLLOCAL SFTPClient(const char*, const uint32_t);
    DLLLOCAL SFTPClient(QoreURL& url, const uint32_t = 0);

    DLLLOCAL virtual int connect(int timeout_ms, ExceptionSink* xsink) override {
        return sftpConnect(timeout_ms, xsink);
    }

    DLLLOCAL int sftpConnect(int timeout_ms, ExceptionSink* xsink);

    DLLLOCAL bool sftpIsAliveEx(int timeout_ms, ExceptionSink* xsink);

    DLLLOCAL bool sftpIsAlive(int timeout_ms) {
        ExceptionSink xsink;
        bool rv = sftpIsAliveEx(timeout_ms, &xsink);
        xsink.clear();
        return rv;
    }

    //DLLLOCAL QoreStringNode* sftpPath(ExceptionSink* xsink);
    DLLLOCAL QoreStringNode* sftpPath();
    DLLLOCAL QoreStringNode* sftpChdir(const char* nwd, int timeout_ms, ExceptionSink* xsink);
    DLLLOCAL QoreHashNode* sftpList(const char* path, int timeout_ms, int64 max_entries, ExceptionSink* xsink);
    //! Reserves the client for a non-blocking poll operation
    /** A poll operation drives the session from the caller's thread between waits, so no other
        operation may use the client while one is in progress.

        @return 0 for OK, -1 if an exception was raised
    */
    DLLLOCAL int reservePollOperation(ExceptionSink* xsink) {
        AutoLocker al(m);
        if (!stream_callbacks.empty()) {
            xsink->raiseException("SFTP-EXCHANGE-BUSY", "a stream callback owns this client");
            return -1;
        }
        if (poll_op_in_progress) {
            xsink->raiseException("SSH2-POLL-IN-PROGRESS",
                "a non-blocking poll operation is already in progress on this object");
            return -1;
        }
        if (connect_in_progress) {
            xsink->raiseException("SSH2-CONNECT-IN-PROGRESS",
                "cannot start a non-blocking poll operation while SSH2Base::connect() is in progress");
            return -1;
        }
        poll_op_in_progress = true;
        return 0;
    }

    DLLLOCAL QoreListNode* listExchangeDirectory(const QoreStringNode* path, const QoreStringNode* profile,
        const QoreStringNode* pin, int64 timeout, int64 max_entries, ExceptionSink* xsink);
    DLLLOCAL QoreListNode* sftpListFull(const char* path, int timeout_ms, int64 max_entries, ExceptionSink* xsink);
    DLLLOCAL int sftpMkdir(const char* dir, const int mode, int timeout_ms, ExceptionSink* xsink);
    DLLLOCAL int sftpRmdir(const char* dir, int timeout_ms, ExceptionSink* xsink);
    DLLLOCAL int sftpRename(const char* from, const char* to, int timeout_ms, ExceptionSink* xsink);
    DLLLOCAL int sftpUnlink(const char* file, int timeout_ms, ExceptionSink* xsink);
    DLLLOCAL int sftpChmod(const char* file, const int mode, int timeout_ms, ExceptionSink* xsink);

    //! Sets the limit in bytes of a file read into memory; 0 means no limit
    DLLLOCAL int setMaxResponseBodySize(int64 size, ExceptionSink* xsink) {
        if (size < 0) {
            xsink->raiseException("SFTPCLIENT-OPTION-ERROR", "the limit of a file read into memory must not be "
                "negative; got " QLLD, size);
            return -1;
        }
        max_response_body_size = size;
        return 0;
    }

    //! Returns the limit in bytes of a file read into memory; 0 means no limit
    DLLLOCAL int64 getMaxResponseBodySize() const {
        return max_response_body_size;
    }

    //! Checks that \a more bytes after \a have bytes of a file read into memory stay within \a limit (0: no limit)
    /** Raises \c SFTPCLIENT-RESPONSE-BODY-TOO-LARGE and returns -1 if they do not.  The size of a file that the server
        states is not used: the memory for a file grows with the data received
    */
    DLLLOCAL static int checkMemoryRead(int64 limit, size_t have, size_t more, const char* meth, const char* fname,
            ExceptionSink* xsink) {
        if (limit > 0 && (more > (uint64_t)limit || have > (uint64_t)limit - more)) {
            xsink->raiseException("SFTPCLIENT-RESPONSE-BODY-TOO-LARGE", "%s(): '%s' is longer than the limit of "
                QLLD " bytes for a file read into memory (max_response_body_size)", meth, fname, limit);
            return -1;
        }
        return 0;
    }

    DLLLOCAL BinaryNode* sftpGetFile(const char* file, int timeout_ms, ExceptionSink* xsink);
    DLLLOCAL QoreStringNode* sftpGetTextFile(const char* file, int timeout_ms, const QoreEncoding *encoding, ExceptionSink* xsink);
    DLLLOCAL size_t sftpPutFile(const char* data, size_t len, const char* fname, int mode, int timeout_ms, ExceptionSink* xsink);

    // returns the number of bytes transferred or -1 if an error occurred
    DLLLOCAL int64 sftpRetrieveFile(const char* remote_file, const char* local_file, int timeout_ms, int mode, ExceptionSink* xsink);
    // returns the number of bytes transferred or -1 if an error occurred
    DLLLOCAL int64 sftpGet(const char* remote_file, OutputStream* os, int timeout_ms, ExceptionSink* xsink);
    // returns the number of bytes transferred or -1 if an error occurred
    DLLLOCAL int64 sftpTransferFile(const char* local_path, const char* remote_path, int mode, int timeout_ms, ExceptionSink* xsink);
    // returns the number of bytes transferred or -1 if an error occurred
    DLLLOCAL int64 sftpPut(InputStream* is, const char* remote_path, int mode, int timeout_ms, ExceptionSink* xsink);

    DLLLOCAL int sftpGetAttributes(const char* fname, LIBSSH2_SFTP_ATTRIBUTES* attrs, int timeout_ms, ExceptionSink* xsink);
    DLLLOCAL int sftpLGetAttributes(const char* fname, LIBSSH2_SFTP_ATTRIBUTES* attrs, int timeout_ms, ExceptionSink* xsink);

    DLLLOCAL int sftpSymlink(const char* target, const char* link_path, int timeout_ms, ExceptionSink* xsink);
    DLLLOCAL QoreStringNode* sftpReadlink(const char* path, int timeout_ms, ExceptionSink* xsink);
    DLLLOCAL int sftpChown(const char* path, int uid, int gid, int timeout_ms, ExceptionSink* xsink);
#ifdef HAVE_LIBSSH2_SFTP_STATVFS
    DLLLOCAL QoreHashNode* sftpStatvfs(const char* path, int timeout_ms, ExceptionSink* xsink);
#endif

    DLLLOCAL QoreHashNode* exchange(InputStream* input, const QoreStringNode* local_path,
        const QoreHashNode* spec, int64 timeout, ExceptionSink* xsink);

    DLLLOCAL QoreHashNode* sftpInfo(ExceptionSink* xsink);
};

// maybe this should go to ssh2-module.h?
extern AbstractQoreNode* SSH2C_setUser(QoreObject*, SSH2Client*, const QoreListNode*, ExceptionSink*);
extern AbstractQoreNode* SSH2C_setPassword(QoreObject*, SSH2Client*, const QoreListNode*, ExceptionSink*);
extern AbstractQoreNode* SSH2C_setKeys(QoreObject*, SSH2Client*, const QoreListNode*, ExceptionSink*);

static inline std::string absolute_filename(const SFTPClient* me, const char* f) {
    if (!f)
        return std::string();

    // absolute path
    if (f[0] == '/')
        return std::string(f);

    // all other cases: put the sftppath in front
    return me->sftppath + "/" + f;
}

#endif // _QORE_SFTPCLIENT_H
