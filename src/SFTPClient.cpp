/* -*- indent-tabs-mode: nil -*- */
/*
    SFTPClient.cpp

    libssh2 SFTP client integration into qore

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

#include "SFTPClient.h"
#include "SftpPollOperation.h"

#include <memory>
#include <chrono>
#include <string>
#include <map>
#include <utility>
#include <sys/types.h>
#include <sys/stat.h>
#ifdef HAVE_PWD_H
#include <pwd.h>
#endif
#include <assert.h>
#include <unistd.h>

static const char* SFTPCLIENT_CONNECT_ERROR = "SFTPCLIENT-CONNECT-ERROR";
static const char* SFTPCLIENT_TIMEOUT = "SFTPCLIENT-TIMEOUT";

static const char* ssh2_mode_to_perm(mode_t mode, QoreString& perm) {
    const char* type;
    if (S_ISBLK(mode)) {
        type = "BLOCK-DEVICE";
        perm.concat('b');
    } else if (S_ISDIR(mode)) {
        type = "DIRECTORY";
        perm.concat('d');
    } else if (S_ISCHR(mode)) {
        type = "CHARACTER-DEVICE";
        perm.concat('c');
    } else if (S_ISFIFO(mode)) {
        type = "FIFO";
        perm.concat('p');
    }
#ifdef S_ISLNK
    else if (S_ISLNK(mode)) {
        type = "SYMBOLIC-LINK";
        perm.concat('l');
    }
#endif
#ifdef S_ISSOCK
    else if (S_ISSOCK(mode)) {
        type = "SOCKET";
        perm.concat('s');
    }
#endif
    else if (S_ISREG(mode)) {
        type = "REGULAR";
        perm.concat('-');
    } else {
        type = "UNKNOWN";
        perm.concat('?');
    }

    // add user permission flags
    perm.concat(mode & S_IRUSR ? 'r' : '-');
    perm.concat(mode & S_IWUSR ? 'w' : '-');
#ifdef S_ISUID
    if (mode & S_ISUID)
        perm.concat(mode & S_IXUSR ? 's' : 'S');
    else
        perm.concat(mode & S_IXUSR ? 'x' : '-');
#else
    // Windows
    perm.concat('-');
#endif

   // add group permission flags
#ifdef S_IRGRP
    perm.concat(mode & S_IRGRP ? 'r' : '-');
    perm.concat(mode & S_IWGRP ? 'w' : '-');
#else
    // Windows
    perm.concat("--");
#endif
#ifdef S_ISGID
    if (mode & S_ISGID)
        perm.concat(mode & S_IXGRP ? 's' : 'S');
    else
        perm.concat(mode & S_IXGRP ? 'x' : '-');
#else
    // Windows
    perm.concat('-');
#endif

#ifdef S_IROTH
    // add other permission flags
    perm.concat(mode & S_IROTH ? 'r' : '-');
    perm.concat(mode & S_IWOTH ? 'w' : '-');
#ifdef S_ISVTX
    if (mode & S_ISVTX)
        perm.concat(mode & S_IXOTH ? 't' : 'T');
    else
#endif
        perm.concat(mode & S_IXOTH ? 'x' : '-');
#else
    // Windows
    perm.concat("---");
#endif

    return type;
}

/**
 * SFTPClient constructor
 *
 * this is for creating the connection to the host/port given.
 * this raises errors if the host/port cannot be resolved
 */
SFTPClient::SFTPClient(const char* hostname, const uint32_t port) : SSH2Client(hostname, port), sftp_session(0) {
   printd(5, "SFTPClient::SFTPClient() this: %p\n", this);
}

SFTPClient::SFTPClient(QoreURL &url, const uint32_t port) : SSH2Client(url, port), sftp_session(0) {
   printd(5, "SFTPClient::SFTPClient() this: %p\n", this);
}

/*
 * close session/connection
 * free resources
 */
SFTPClient::~SFTPClient() {
   QORE_TRACE("SFTPClient::~SFTPClient()");
   printd(5, "SFTPClient::~SFTPClient() this: %p\n", this);

    doShutdown(DEFAULT_TIMEOUT_MS);
}

void SFTPClient::doShutdown(int timeout_ms, ExceptionSink* xsink) {
    if (sftp_session) {
        BlockingHelper bh(this);

        while (mustRepeatUnlocked(libssh2_sftp_shutdown(sftp_session))) {
            // EAGAIN retains the SFTP channel: if the server does not answer, the wait shuts the connection down, and
            // the next call observes EOF and releases it
            waitSocketUnlocked(xsink, SFTPCLIENT_TIMEOUT, "SFTPCLIENT-DISCONNECT", "SFTPClient::disconnect",
                timeout_ms, true);
        }
        sftp_session = nullptr;
        ++sftp_session_gen;
    }
}

/*
 * cleanup
 */
void SFTPClient::deref(ExceptionSink* xsink) {
    if (ROdereference()) {
        // this function must be called before the QoreSocket object is destroyed
        socket.cleanup(xsink);
        delete this;
    }
}

int SFTPClient::sftpEnsureConnectedUnlocked(const char* meth, int timeout_ms, ExceptionSink* xsink) {
    // a request between two steps of a poll operation, or while a transfer stream callback still holds its
    // handle on the session, would wait for the other operation's answers or close the connection under it
    if (checkBusyUnlocked(meth, xsink)) {
        return -1;
    }
    if (sftp_session) {
        ExceptionSink probe;
        if (sftpIsAliveUnlocked(timeout_ms, &probe)) {
            return 0;
        }
        // only an error of the connection leads to a new one.  A timeout does not: the server had the time of the call for
        // its answer, and a new connection would start it again; a cancellation of the call is for the caller
        QoreStringDataHelper err(probe.getExceptionErr());
        if (err && strcmp(err.c_str(), SSH2_ERROR) && strcmp(err.c_str(), "SFTPCLIENT-ERROR")) {
            xsink->assimilate(probe);
            return -1;
        }
        // the server closed the connection
        probe.clear();
    }
    return sftpConnectUnlocked(timeout_ms, xsink);
}

int SFTPClient::disconnectUnlocked(bool force, int timeout_ms, AbstractDisconnectionHelper* adh, ExceptionSink* xsink) {
    //printd(5, "SFTPClient::disconnectUnlocked() force: %d timeout_ms: %d adh: %p xsink: %p\n", force, timeout_ms, adh, xsink);
    int rc;

    // disconnect dependent objects first
    if (adh)
        adh->preDisconnect();

    // a stream callback still owns its reservation until it returns, even after disconnect: its handle is closed
    // here, while the session is still there, and its operation fails when the callback returns; each close is
    // made in non-blocking mode, within the disconnect's timeout, and without the transfer's exception sink
    if (!stream_callbacks.empty()) {
        setBlockingUnlocked(false);
        for (QSftpHelper* h : stream_callbacks) {
            h->closeForDisconnect(timeout_ms);
        }
    }

    // the same for a poll operation; other calls on the client are refused meanwhile, so this is a safeguard
    if (poll_op) {
        poll_op->releaseSessionUnlocked(timeout_ms);
    }

    // close sftp session if not null
    doShutdown(timeout_ms, xsink);

    // close ssh session if not null
    rc = SSH2Client::disconnectUnlocked(force, timeout_ms, nullptr, xsink);

    return rc;
}

// raises an exception and returns -1 if a directory has more entries than the caller allows; 0 means no limit
static int checkListSize(int64 entries, int64 max_entries, const std::string& path, ExceptionSink* xsink) {
    if (!max_entries || entries <= max_entries) {
        return 0;
    }
    xsink->raiseException("SFTPCLIENT-LIST-LIMIT", "directory '%s' has more than the %lld entries allowed",
        path.c_str(), static_cast<long long>(max_entries));
    return -1;
}

QoreHashNode* SFTPClient::sftpList(const char* path, int timeout_ms, int64 max_entries, ExceptionSink* xsink) {
    AutoLocker al(m);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::list", timeout_ms, xsink)) {
        return nullptr;
    }

    std::string pstr;
    if (!path) // there is no path given so we use the sftpPath
        pstr = sftppath;
    else if (path[0] == '/') // absolute path, take it
        pstr = path;
    else // relative path
        pstr = sftppath + "/" + path;

    BlockingHelper bh(this);

    QSftpHelper qh(this, "SFTPCLIENT-LIST-ERROR", "SFTPClient::list", timeout_ms, xsink);

    {
        QoreSocketTimeoutHelper th(socket, "list");

        do {
            qh.assign(libssh2_sftp_opendir(sftp_session, pstr.c_str()));
            if (!qh) {
                if (libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_EAGAIN) {
                    if (qh.waitSocket())
                        return nullptr;
                } else {
                    qh.err("error reading directory '%s'", pstr.c_str());
                    return nullptr;
                }
            }
        } while (!qh);
    }

    // create objects after only possible error
    ReferenceHolder<QoreListNode> files(new QoreListNode(stringTypeInfo), xsink);
    ReferenceHolder<QoreListNode> dirs(new QoreListNode(stringTypeInfo), xsink);
    ReferenceHolder<QoreListNode> links(new QoreListNode(stringTypeInfo), xsink);

    char buff[PATH_MAX];
    LIBSSH2_SFTP_ATTRIBUTES attrs;
    int64 entries = 0;

    while (true) {
        int rc;
        while ((rc = libssh2_sftp_readdir(*qh, buff, sizeof(buff), &attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return nullptr;
        }
        if (!rc)
            break;
        if (rc < 0) {
            qh.err("error reading directory '%s'", pstr.c_str());
            return nullptr;
        }
        if (checkListSize(++entries, max_entries, pstr, xsink)) {
            return nullptr;
        }
        if (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) {
            // contains st_mode() from sys/stat.h
            if (S_ISDIR(attrs.permissions))
                dirs->push(new QoreStringNode(buff), xsink);
#ifdef S_ISLNK
            else if (S_ISLNK(attrs.permissions))
                links->push(new QoreStringNode(buff), xsink);
#endif
            else // everything else is a file
                files->push(new QoreStringNode(buff), xsink);
        } else
            // no info for filetype. we take it as file
            files->push(new QoreStringNode(buff), xsink);
    }

    ReferenceHolder<QoreHashNode> ret(new QoreHashNode(hashdeclSftpDirInfo, xsink), xsink);

    ret->setKeyValue("path", new QoreStringNode(pstr.c_str()), xsink);
    // QoreListNode::sort() returns a new QoreListNode object
    ret->setKeyValue("directories", dirs->sort(xsink), xsink);
    ret->setKeyValue("files", files->sort(xsink), xsink);
    ret->setKeyValue("links", links->sort(xsink), xsink);

    return ret.release();
}

QoreListNode* SFTPClient::sftpListFull(const char* path, int timeout_ms, int64 max_entries, ExceptionSink* xsink) {
    AutoLocker al(m);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::listFull", timeout_ms, xsink)) {
        return nullptr;
    }

    return sftpListFullUnlocked(path, timeout_ms, max_entries, xsink);
}

QoreListNode* SFTPClient::sftpListFullUnlocked(const char* path, int timeout_ms, int64 max_entries,
        ExceptionSink* xsink) {
    std::string pstr;
    if (!path) // there is no path given so we use the sftpPath
        pstr = sftppath;
    else if (path[0] == '/') // absolute path, take it
        pstr = path;
    else // relative path
        pstr = sftppath + "/" + path;

    BlockingHelper bh(this);

    QSftpHelper qh(this, "SFTPCLIENT-LISTFULL-ERROR", "SFTPClient::listFull", timeout_ms, xsink);

    {
        QoreSocketTimeoutHelper th(socket, "list");

        do {
            qh.assign(libssh2_sftp_opendir(sftp_session, pstr.c_str()));
            if (!qh) {
                if (libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_EAGAIN) {
                    if (qh.waitSocket())
                        return nullptr;
                } else {
                    qh.err("error reading directory '%s'", pstr.c_str());
                    return nullptr;
                }
            }
        } while (!qh);
    }

    // create objects after only possible error
    ReferenceHolder<QoreListNode> rv(new QoreListNode(hashdeclSftpFileInfo->getTypeInfo()), xsink);

    char buff[PATH_MAX];
    LIBSSH2_SFTP_ATTRIBUTES attrs;
    int64 entries = 0;

    while (true) {
        if (qore_check_cancel(xsink, "SFTP list directory")) {
            return nullptr;
        }
        int rc;
        while ((rc = libssh2_sftp_readdir(*qh, buff, sizeof(buff), &attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return nullptr;
        }
        if (!rc)
            break;
        if (rc < 0) {
            qh.err("error reading directory '%s'", pstr.c_str());
            return nullptr;
        }
        if (checkListSize(++entries, max_entries, pstr, xsink)) {
            return nullptr;
        }

        ReferenceHolder<QoreHashNode> h(new QoreHashNode(hashdeclSftpFileInfo, xsink), xsink);
        h->setKeyValue("name", new QoreStringNode(buff, static_cast<size_t>(rc)), xsink);

        if (attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) {
            h->setKeyValue("size", attrs.filesize, xsink);
        }
        if (attrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) {
            h->setKeyValue("atime", DateTimeNode::makeAbsolute(currentTZ(), attrs.atime), xsink);
            h->setKeyValue("mtime", DateTimeNode::makeAbsolute(currentTZ(), attrs.mtime), xsink);
        }
        if (attrs.flags & LIBSSH2_SFTP_ATTR_UIDGID) {
            h->setKeyValue("uid", attrs.uid, xsink);
            h->setKeyValue("gid", attrs.gid, xsink);
        }
        if (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) {
            SimpleRefHolder<QoreStringNode> perm(new QoreStringNode);
            const char* type = ssh2_mode_to_perm(attrs.permissions, **perm);
            h->setKeyValue("mode", attrs.permissions, xsink);
            h->setKeyValue("type", new QoreStringNode(type), xsink);
            h->setKeyValue("perm", perm.release(), xsink);
        }

        rv->push(h.release(), xsink);
    }

    return rv.release();
}

// return 0 if ok, -1 otherwise
int SFTPClient::sftpChmod(const char* file, const int mode, int timeout_ms, ExceptionSink* xsink) {
    static const char* SFTPCLIENT_CHMOD_ERROR = "SFTPCLIENT-CHMOD-ERROR";

    assert(file);

    AutoLocker al(m);

    if (checkBusyUnlocked("SFTPClient::chmod", xsink)) {
        return -2;
    }

    QSftpHelper qh(this, SFTPCLIENT_CHMOD_ERROR, "SFTPClient::chmod", timeout_ms, xsink);

    if (!file || !file[0]) {
        qh.err("file argument is empty");
        return -3;
    }

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::chmod", timeout_ms, xsink)) {
        return -2;
    }

    std::string pstr;
    if (file[0] == '/')
        pstr = std::string(file);
    else
        pstr = sftppath + "/" + std::string(file);

    BlockingHelper bh(this);

    // try to get stats for this file
    LIBSSH2_SFTP_ATTRIBUTES attrs;

    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "chmod");

        while ((rc = libssh2_sftp_stat(sftp_session, pstr.c_str(), &attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return -3;
        }
    }

    if (rc < 0) {
        qh.err("libssh2_sftp_stat(%s) returned an error", pstr.c_str());
        return rc;
    }

    // overwrite permissions
    if (!(attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS)) {
        qh.err("permissions not supported by sftp server");
        return -3;
    }

    // set the permissions for file only (ugo)
    unsigned long newmode = (attrs.permissions & (-1^SFTP_UGOMASK)) | (mode & SFTP_UGOMASK);
    attrs.permissions = newmode;

    {
        QoreSocketTimeoutHelper th(socket, "chmod");

        // set the permissions (stat). it happens that we get a 'SFTP Protocol Error' so we check manually
        while ((rc = libssh2_sftp_setstat(sftp_session, pstr.c_str(), &attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return -3;
        }
    }

    if (rc < 0) {
        {
            QoreSocketTimeoutHelper th(socket, "chmod");

            // re-read the attributes
            while ((rc = libssh2_sftp_stat(sftp_session, pstr.c_str(), &attrs)) == LIBSSH2_ERROR_EAGAIN) {
                if (qh.waitSocket())
                return -3;
            }
        }

        // they are how they should be, so we are done
        if (rc >= 0 && attrs.permissions == newmode)
            return 0;

        // ok, there was a error
        qh.err("libssh2_sftp_setstat(%s) returned an error", pstr.c_str());
    }

    return rc;
}

// return 0 if ok, -1 otherwise
int SFTPClient::sftpMkdir(const char* dir, const int mode, int timeout_ms, ExceptionSink* xsink) {
    assert(dir);

    AutoLocker al(m);

    if (checkBusyUnlocked("SFTPClient::mkdir", xsink)) {
        return -2;
    }

    QSftpHelper qh(this, "SFTPCLIENT-MKDIR-ERROR", "SFTPClient::mkdir", timeout_ms, xsink);

    if (!dir || !dir[0]) {
        qh.err("directory name is empty");
        return -3;
    }

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::mkdir", timeout_ms, xsink)) {
        return -2;
    }

    std::string pstr;
    if (dir[0] == '/')
        pstr = std::string(dir);
    else
        pstr = sftppath + "/" + std::string(dir);

    BlockingHelper bh(this);

    int rc;

    {
        QoreSocketTimeoutHelper th(socket, "mkdir");

        while ((rc = libssh2_sftp_mkdir(sftp_session, pstr.c_str(), mode)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return -3;
        }
    }

    if (rc < 0)
        qh.err("libssh2_sftp_mkdir(%s) returned an error", pstr.c_str());

    return rc;
}

int SFTPClient::sftpRmdir(const char* dir, int timeout_ms, ExceptionSink* xsink) {
    assert(dir);

    AutoLocker al(m);

    if (checkBusyUnlocked("SFTPClient::rmdir", xsink)) {
        return -2;
    }

    QSftpHelper qh(this, "SFTPCLIENT-RMDIR-ERROR", "SFTPClient::rmdir", timeout_ms, xsink);

    if (!dir || !dir[0]) {
        qh.err("directory name is empty");
        return -3;
    }

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::rmdir", timeout_ms, xsink)) {
        return -2;
    }

    std::string pstr;
    if (dir[0] == '/')
        pstr = std::string(dir);
    else
        pstr = sftppath + "/" + std::string(dir);

    BlockingHelper bh(this);

    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "rmdir");

        while ((rc = libssh2_sftp_rmdir(sftp_session, pstr.c_str())) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return -3;
        }
    }

    if (rc < 0)
        qh.err("libssh2_sftp_rmdir(%s) returned an error", pstr.c_str());

    return rc;
}

int SFTPClient::sftpRename(const char* from, const char* to, int timeout_ms, ExceptionSink* xsink) {
    assert(from && to);

    AutoLocker al(m);

    QSftpHelper qh(this, "SFTPCLIENT-RENAME-ERROR", "SFTPClient::rename", timeout_ms, xsink);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::rename", timeout_ms, xsink)) {
        return -2;
    }

    std::string fstr, tstr;
    fstr = absolute_filename(this, from);
    tstr = absolute_filename(this, to);

    BlockingHelper bh(this);

    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "rename");

        while ((rc = libssh2_sftp_rename(sftp_session, fstr.c_str(), tstr.c_str())) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return -3;
        }
    }

    if (rc < 0)
        qh.err("libssh2_sftp_rename(%s, %s) returned an error", fstr.c_str(), tstr.c_str());

    return rc;
}

int SFTPClient::sftpUnlink(const char* file, int timeout_ms, ExceptionSink* xsink) {
    assert(file);

    AutoLocker al(m);

    QSftpHelper qh(this, "SFTPCLIENT-REMOVEFILE-ERROR", "SFTPClient::removeFile", timeout_ms, xsink);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::removeFile", timeout_ms, xsink)) {
        return -2;
    }

    std::string fstr;
    if (file[0] == '/')
        fstr = std::string(file);
    else
        fstr = sftppath + "/" + std::string(file);

    BlockingHelper bh(this);

    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "unlink");

        while ((rc = libssh2_sftp_unlink(sftp_session, fstr.c_str())) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return -3;
        }
    }

    if (rc < 0)
        qh.err("libssh2_sftp_unlink(%s) returned an error", fstr.c_str());

    return rc;
}

QoreStringNode* SFTPClient::sftpChdir(const char* nwd, int timeout_ms, ExceptionSink* xsink) {
    char buff[PATH_MAX] = { '\0' };

    AutoLocker al(m);

    QSftpHelper qh(this, "SFTPCLIENT-CHDIR-ERROR", "SFTPClient::chdir", timeout_ms, xsink);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::chdir", timeout_ms, xsink)) {
        return nullptr;
    }

    // calc the path. if it starts with '/', replace with nwd
    std::string npath;
    if (!nwd)
        npath = sftppath;
    else if (nwd[0] == '/')
        npath = std::string(nwd);
    else
        npath = sftppath + "/" + std::string(nwd);

    BlockingHelper bh(this);

    // returns the amount of chars
    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "chdir");

        while ((rc = libssh2_sftp_symlink_ex(sftp_session, npath.c_str(), npath.size(), buff, sizeof(buff) - 1, LIBSSH2_SFTP_REALPATH)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return nullptr;
        }
    }
    if (rc <= 0) {
        qh.err("failed to retrieve the remote path for: '%s'", npath.c_str());
        return nullptr;
    }

    // check if it is a directory
    {
        QoreSocketTimeoutHelper th(socket, "chdir");

        do {
            qh.assign(libssh2_sftp_opendir(sftp_session, buff));
            if (!qh) {
                if (libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_EAGAIN) {
                    if (qh.waitSocket())
                        return nullptr;
                } else {
                    qh.err("'%s' is not a directory", buff);
                    return nullptr;
                }
            }
        } while (!qh);
    }

    // save new path
    sftppath = buff;

    return new QoreStringNode(sftppath);
}

QoreStringNode* SFTPClient::sftpPathUnlocked() {
   return sftppath.empty() ? nullptr : new QoreStringNode(sftppath);
}

QoreStringNode* SFTPClient::sftpPath() {
   AutoLocker al(m);
   return sftpPathUnlocked();
}

/**
 * SFTPClient::sftpIsAliveUnlocked returns true if connection is alive, false otherwise
 */
bool SFTPClient::sftpIsAliveUnlocked(int timeout_ms, ExceptionSink* xsink) {
    if (!sftp_session) {
        return false;
    }

    std::string path = sftppath.empty() ? std::string("/") : sftppath;

    // in blocking mode, libssh2 waits for the server without regard to the timeout
    BlockingHelper bh(this);

    QSftpHelper qh(this, "SFTPCLIENT-ERROR", "SFTPClient::isAliveEx", timeout_ms, xsink);
    while (true) {
        qh.assign(libssh2_sftp_opendir(sftp_session, path.c_str()));
        if (qh) {
            break;
        }
        int err = libssh2_session_last_errno(ssh_session);
        if (err == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket()) {
                return false;
            }
            continue;
        }
        // We consider error 43 as disconnected
        if (err != LIBSSH2_ERROR_SOCKET_RECV) {
            qh.err("SFTP connection test ended with error: %i", err);
        }
        return false;
    }
    // the connection is closed if the server does not answer the close of the directory
    qh.close();
    return sftp_session != nullptr;
}

bool SFTPClient::socketClosedByServerUnlocked() const {
    char c;
    // data that was not read yet comes before the end of the stream; it stays in the socket
    ssize_t rc;
    do {
        rc = recv(session_fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
    } while (rc < 0 && errno == EINTR);
    return !rc || (rc < 0 && errno != EAGAIN && errno != EWOULDBLOCK);
}

/**
 * SFTPClient::sftpIsAlive returns 1 if connection is alive, 0 otherwise
 */
bool SFTPClient::sftpIsAliveEx(int timeout_ms, ExceptionSink* xsink) {
    AutoLocker al(m);
    // no request while a poll operation or an active transfer stream uses the session: the answer is what is known
    if (poll_op_in_progress || hasActiveStreamCallbackUnlocked()) {
        return sftp_session && socket.isOpen() && !socketClosedByServerUnlocked();
    }
    return sftpIsAliveUnlocked(timeout_ms, xsink);
}
/**
 * connect()
 * returns:
 * 0	ok
 * 1	host not found
 * 2	port not identified
 * 3	socket not created
 * 4	session init failure
 */
int SFTPClient::sftpConnectUnlocked(int timeout_ms, ExceptionSink* xsink, const std::function<bool()>& check_peer,
        bool require_known) {
    if (checkBusyUnlocked("SFTPClient::connect", xsink)) {
        return -1;
    }

    if (connect_in_progress) {
        xsink->raiseException("SSH2-CONNECT-IN-PROGRESS", "an SFTP connection is already being established");
        return -1;
    }
    ConnectInProgressHelper connecting(*this);
    if (sftp_session) {
        disconnectUnlocked(true, timeout_ms);
    }

    int rc;

    rc = sshConnectUnlocked(timeout_ms, xsink, check_peer, require_known);
    if (rc)
        return rc;

    QORE_TRACE("SFTPClient::connect()");

    BlockingHelper bh(this);

    QSftpHelper qh(this, SFTPCLIENT_CONNECT_ERROR, "SFTPClient::connect", timeout_ms, xsink);

    {
        QoreSocketTimeoutHelper th(socket, "connect (SFTP session)");

        do {
            // init sftp session
            sftp_session = libssh2_sftp_init(ssh_session);

            if (!sftp_session) {
                if (libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_EAGAIN) {
                    if (qh.waitSocket())
                        return -1;
                } else {
                    if (xsink)
                        qh.err("Unable to initialize SFTP session");
                    disconnectUnlocked(true, timeout_ms); // force shutdown
                    return -1;
                }
            }
        } while (!sftp_session);
        ++sftp_session_gen;
    }

    if (sftppath.empty()) {
        // get the cwd for the path
        char buff[PATH_MAX];
        {
            QoreSocketTimeoutHelper th(socket, "connect (SFTP realpath)");

            // returns the amount of chars
            while ((rc = libssh2_sftp_symlink_ex(sftp_session, ".", 1, buff, sizeof(buff) - 1, LIBSSH2_SFTP_REALPATH)) == LIBSSH2_ERROR_EAGAIN) {
                if (qh.waitSocket())
                    return -1;
            }
        }
        if (rc <= 0) {
            if (xsink)
                qh.err("libssh2_sftp_realpath() returned an error");
            disconnectUnlocked(true, timeout_ms); // force shutdown
            return -1;
        }
        // for safety: do end string
        buff[rc] = '\0';
        sftppath = buff;
    }

    return 0;
}

int SFTPClient::sftpConnect(int timeout_ms, ExceptionSink* xsink) {
    AutoLocker al(m);

    return sftpConnectUnlocked(timeout_ms, xsink);
}

BinaryNode* SFTPClient::sftpGetFile(const char* file, int timeout_ms, ExceptionSink* xsink) {
    AutoLocker al(m);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::getFile", timeout_ms, xsink)) {
        return nullptr;
    }

    std::string fname = absolute_filename(this, file);

    BlockingHelper bh(this);

    QSftpHelper qh(this, "SFTPCLIENT-GETFILE-ERROR", "SFTPClient::getFile", timeout_ms, xsink);

    LIBSSH2_SFTP_ATTRIBUTES attrs;
    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "getFile (stat)");

        while ((rc = libssh2_sftp_stat(sftp_session, fname.c_str(), &attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return nullptr;
        }
    }
    if (rc < 0) {
        qh.err("libssh2_sftp_stat(%s) returned an error", fname.c_str());
        return nullptr;
    }

    {
        QoreSocketTimeoutHelper th(socket, "getFile (open)");

        // open handle
        do {
            qh.assign(libssh2_sftp_open(sftp_session, fname.c_str(), LIBSSH2_FXF_READ, attrs.permissions));
            if (!qh) {
                if (libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_EAGAIN) {
                    if (qh.waitSocket())
                        return nullptr;
                }
                else {
                    qh.err("libssh2_sftp_open(%s) returned an error", fname.c_str());
                    return nullptr;
                }
            }
        } while (!qh);
    }

    // close file
    // errors can be ignored, because by the time we close, we should have already what we want

    // the memory for the file grows with the data received: the size that the server states is not used, and the
    // file is read until its end
    SimpleRefHolder<BinaryNode> bn(new BinaryNode);
    std::unique_ptr<char[]> buf(new char[QSSH2_SFTP_READ_BUFSIZE]);
    int64 limit = max_response_body_size;

    QoreSocketThroughputHelper th(socket, false);

    size_t tot = 0;
    unsigned reads = 0;
    while (true) {
        while ((rc = libssh2_sftp_read(*qh, buf.get(), QSSH2_SFTP_READ_BUFSIZE)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return nullptr;
        }
        if (rc < 0) {
            qh.err("libssh2_sftp_read() failed: total read: " QLLD " while reading '%s'", tot, fname.c_str());
            return nullptr;
        }
        if (!rc) {
            break;
        }
        // while data keeps arriving, nothing waits: a cancellation of the thread is checked every few reads
        if (!(++reads % QSSH2_SFTP_CANCEL_CHECK_INTERVAL) && qore_check_cancel(xsink, "SFTPClient::getFile")) {
            return nullptr;
        }
        if (checkMemoryRead(limit, tot, rc, "SFTPClient::getFile", fname.c_str(), xsink)) {
            return nullptr;
        }
        bn->append(buf.get(), rc);
        if (bn->size() != tot + rc) {
            xsink->outOfMemory();
            return nullptr;
        }
        tot += rc;
    }

    th.finalize(tot);

    return bn.release();
}

QoreStringNode* SFTPClient::sftpGetTextFile(const char* file, int timeout_ms, const QoreEncoding *encoding, ExceptionSink* xsink) {
    AutoLocker al(m);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::getTextFile", timeout_ms, xsink)) {
        return nullptr;
    }

    std::string fname = absolute_filename(this, file);

    BlockingHelper bh(this);

    QSftpHelper qh(this, "SFTPCLIENT-GETTEXTFILE-ERROR", "SFTPClient::getTextFile", timeout_ms, xsink);

    LIBSSH2_SFTP_ATTRIBUTES attrs;
    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "getTextFile (stat)");

        while ((rc = libssh2_sftp_stat(sftp_session, fname.c_str(), &attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return nullptr;
        }
    }
    if (rc < 0) {
        qh.err("libssh2_sftp_stat(%s) returned an error", fname.c_str());
        return nullptr;
    }

    {
        QoreSocketTimeoutHelper th(socket, "getTextFile (open)");

        // open handle
        do {
            qh.assign(libssh2_sftp_open(sftp_session, fname.c_str(), LIBSSH2_FXF_READ, attrs.permissions));
            if (!qh) {
                if (libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_EAGAIN) {
                    if (qh.waitSocket())
                        return nullptr;
                } else {
                    qh.err("libssh2_sftp_open(%s) returned an error", fname.c_str());
                    return nullptr;
                }
            }
        } while (!qh);
    }

    // close file
    // errors can be ignored, because by the time we close, we should already have what we want

    // the memory for the text grows with the data received: the size that the server states is not used, and the
    // file is read until its end
    // the text is collected in a binary buffer, whose growth is checked, and then given to the string
    SimpleRefHolder<BinaryNode> bn(new BinaryNode);
    std::unique_ptr<char[]> buf(new char[QSSH2_SFTP_READ_BUFSIZE]);
    int64 limit = max_response_body_size;

    QoreSocketThroughputHelper th(socket, false);

    size_t tot = 0;
    unsigned reads = 0;
    while (true) {
        while ((rc = libssh2_sftp_read(*qh, buf.get(), QSSH2_SFTP_READ_BUFSIZE)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return nullptr;
        }
        if (rc < 0) {
            qh.err("libssh2_sftp_read() failed: total read: " QLLD " while reading '%s'", tot, fname.c_str());
            return nullptr;
        }
        if (!rc) {
            break;
        }
        // while data keeps arriving, nothing waits: a cancellation of the thread is checked every few reads
        if (!(++reads % QSSH2_SFTP_CANCEL_CHECK_INTERVAL) && qore_check_cancel(xsink, "SFTPClient::getTextFile")) {
            return nullptr;
        }
        if (checkMemoryRead(limit, tot, rc, "SFTPClient::getTextFile", fname.c_str(), xsink)) {
            return nullptr;
        }
        bn->append(buf.get(), rc);
        if (bn->size() != tot + rc) {
            xsink->outOfMemory();
            return nullptr;
        }
        tot += rc;
    }
    // the terminating character
    bn->append("", 1);
    if (bn->size() != tot + 1) {
        xsink->outOfMemory();
        return nullptr;
    }
    SimpleRefHolder<QoreStringNode> str(new QoreStringNode(static_cast<char*>(bn->giveBuffer()), tot, tot + 1,
        encoding));

    th.finalize(tot);

    return str.release();
}

int64 SFTPClient::sftpRetrieveFile(const char* remote_file, const char* local_file, int timeout_ms, int mode, ExceptionSink* xsink) {
    // check filesystem sandbox access for writing the local file before any connection is made
    {
        QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
        if (smh && !smh->checkFilesystemAccess(local_file, QSEC_WRITE | QSEC_CREATE, xsink)) {
            return -1;
        }
    }

    AutoLocker al(m);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::retrieveFile", timeout_ms, xsink)) {
        return -1;
    }

    std::string fname = absolute_filename(this, remote_file);

    BlockingHelper bh(this);

    QSftpHelper qh(this, "SFTPCLIENT-RETRIEVEFILE-ERROR", "SFTPClient::getFile", timeout_ms, xsink);

    LIBSSH2_SFTP_ATTRIBUTES attrs;
    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "getFile (stat)");

        while ((rc = libssh2_sftp_stat(sftp_session, fname.c_str(), &attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return -1;
        }
    }
    if (rc < 0) {
        qh.err("libssh2_sftp_stat(%s) returned an error", fname.c_str());
        return -1;
    }

    {
        QoreSocketTimeoutHelper th(socket, "getFile (open)");

        // open handle
        do {
            qh.assign(libssh2_sftp_open(sftp_session, fname.c_str(), LIBSSH2_FXF_READ, attrs.permissions));
            if (!qh) {
                if (libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_EAGAIN) {
                    if (qh.waitSocket())
                        return -1;
                }
                else {
                    qh.err("libssh2_sftp_open(%s) returned an error", fname.c_str());
                    return -1;
                }
            }
        } while (!qh);
    }

    // open output file
    QoreFile f;
    if (f.open2(xsink, local_file, O_CREAT|O_WRONLY|O_TRUNC, mode))
        return -1;

    // allocate a buffer for reading
    std::unique_ptr<char[]> buf(new char[QSSH2_SFTP_READ_BUFSIZE]);

    QoreSocketThroughputHelper th(socket, false);

    size_t tot = 0;

    // the file is read until its end: the size that the server states is not used
    unsigned reads = 0;
    while (true) {
        while ((rc = libssh2_sftp_read(*qh, buf.get(), QSSH2_SFTP_READ_BUFSIZE)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket()) {
                assert(*xsink);
                return -1;
            }
        }
        if (rc < 0) {
            qh.err("libssh2_sftp_read() failed: total read: " QLLD " while reading '%s'", tot, fname.c_str());
            assert(*xsink);
            return -1;
        }
        if (!rc) {
            break;
        }
        // while data keeps arriving, nothing waits: a cancellation of the thread is checked every few reads
        if (!(++reads % QSSH2_SFTP_CANCEL_CHECK_INTERVAL) && qore_check_cancel(xsink, "SFTPClient::retrieveFile")) {
            return -1;
        }
        tot += rc;
        if (f.write(buf.get(), rc, xsink) < 0) {
            assert(*xsink);
            return -1;
        }
    }

    th.finalize(tot);

    return tot;
}

int64 SFTPClient::sftpGet(const char* remote_file, OutputStream *os, int timeout_ms, ExceptionSink* xsink) {
    AutoLocker al(m);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::get", timeout_ms, xsink)) {
        return -1;
    }

    std::string fname = absolute_filename(this, remote_file);

    BlockingHelper bh(this);

    QSftpHelper qh(this, "SFTPCLIENT-GET-ERROR", "SFTPClient::get", timeout_ms, xsink);

    LIBSSH2_SFTP_ATTRIBUTES attrs;
    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "getFile (stat)");

        while ((rc = libssh2_sftp_stat(sftp_session, fname.c_str(), &attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return -1;
        }
    }
    if (rc < 0) {
        qh.err("libssh2_sftp_stat(%s) returned an error", fname.c_str());
        return -1;
    }

    {
        QoreSocketTimeoutHelper th(socket, "getFile (open)");

        // open handle
        do {
            qh.assign(libssh2_sftp_open(sftp_session, fname.c_str(), LIBSSH2_FXF_READ, attrs.permissions));
            if (!qh) {
                if (libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_EAGAIN) {
                    if (qh.waitSocket())
                        return -1;
                }
                else {
                    qh.err("libssh2_sftp_open(%s) returned an error", fname.c_str());
                    return -1;
                }
            }
        } while (!qh);
    }

    // allocate a buffer for reading
    std::unique_ptr<char[]> buf(new char[QSSH2_SFTP_READ_BUFSIZE]);

    QoreSocketThroughputHelper th(socket, false);

    size_t tot = 0;

    // the file is read until its end: the size that the server states is not used
    unsigned reads = 0;
    while (true) {
        while ((rc = libssh2_sftp_read(*qh, buf.get(), QSSH2_SFTP_READ_BUFSIZE)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket()) {
                assert(*xsink);
                return -1;
            }
        }
        if (rc < 0) {
            qh.err("libssh2_sftp_read() failed: total read: " QLLD " while reading '%s'", tot, fname.c_str());
            assert(*xsink);
            return -1;
        }
        if (!rc) {
            break;
        }
        // while data keeps arriving, nothing waits: a cancellation of the thread is checked every few reads
        if (!(++reads % QSSH2_SFTP_CANCEL_CHECK_INTERVAL) && qore_check_cancel(xsink, "SFTPClient::get")) {
            return -1;
        }
        tot += rc;
        {
            StreamCallbackHelper callback(*this, qh);
            AutoUnlocker unlock(m);
            os->write(buf.get(), rc, xsink);
        }
        // another operation may have used the session while the lock was released; the mode is set before any
        // return, so that the handle is also closed in non-blocking mode
        setBlockingUnlocked(false);
        if (*xsink) {
            return -1;
        }
        if (!qh) {
            xsink->raiseException("SFTPCLIENT-GET-ERROR", "the session was closed while the output stream was "
                "written to; total read: " QLLD " while reading '%s'", (int64)tot, fname.c_str());
            return -1;
        }
    }

    th.finalize(tot);

    return tot;
}

bool SFTPClient::sftpOpenForUploadUnlocked(QSftpHelper& qh, const std::string& file, int mode,
        const char* op_label, bool& created_file) {
    created_file = false;
    QoreSocketTimeoutHelper th(socket, op_label);

    // Check whether the path already exists first: only when the server explicitly reports NO_SUCH_FILE do we
    // attempt an exclusive create (with TRUNC as well, in case a server ignores FXF_EXCL).  This avoids both
    // breaking servers that refuse FXF_EXCL (e.g. FX_OP_UNSUPPORTED) and corrupting/deleting pre-existing files
    // on servers that ignore FXF_EXCL.
    bool try_excl = false;
    {
        LIBSSH2_SFTP_ATTRIBUTES attrs;
        int rc;
        while ((rc = libssh2_sftp_stat_ex(sftp_session, file.c_str(), file.size(), LIBSSH2_SFTP_LSTAT, &attrs))
                == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket()) {
                return false;
            }
        }
        if (rc < 0) {
            int serr = libssh2_session_last_errno(ssh_session);
            if (serr == LIBSSH2_ERROR_SFTP_PROTOCOL
                    && libssh2_sftp_last_error(sftp_session) == LIBSSH2_FX_NO_SUCH_FILE) {
                try_excl = true;
            } else if (serr != LIBSSH2_ERROR_SFTP_PROTOCOL) {
                qh.err("libssh2_sftp_stat_ex(%s) returned an error", file.c_str());
                return false;
            }
        }
    }

    if (try_excl) {
        bool fall_back_ordinary = false;
        do {
            qh.assign(libssh2_sftp_open_ex(sftp_session, file.c_str(), file.size(),
                LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_EXCL | LIBSSH2_FXF_TRUNC, mode,
                LIBSSH2_SFTP_OPENFILE));
            if (!qh) {
                int serr = libssh2_session_last_errno(ssh_session);
                if (serr == LIBSSH2_ERROR_EAGAIN) {
                    if (qh.waitSocket()) {
                        return false;
                    }
                } else if (serr == LIBSSH2_ERROR_SFTP_PROTOCOL) {
                    // Fall back to the ordinary open on any SFTP protocol refusal (OP_UNSUPPORTED,
                    // FILE_ALREADY_EXISTS, FAILURE, etc.) so the caller gets the ordinary open's result/error.
                    fall_back_ordinary = true;
                    break;
                } else {
                    qh.err("libssh2_sftp_open_ex(%s) returned an error", file.c_str());
                    return false;
                }
            }
        } while (!qh);

        if (!fall_back_ordinary) {
            created_file = true;
            return true;
        }
    }

    do {
        qh.assign(libssh2_sftp_open_ex(sftp_session, file.c_str(), file.size(),
            LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC, mode, LIBSSH2_SFTP_OPENFILE));
        if (!qh) {
            if (libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_EAGAIN) {
                if (qh.waitSocket()) {
                    return false;
                }
            } else {
                qh.err("libssh2_sftp_open_ex(%s) returned an error", file.c_str());
                return false;
            }
        }
    } while (!qh);

    return true;
}

void SFTPClient::sftpCleanupPartialUploadUnlocked(QSftpHelper& qh, const std::string& file, bool created_file,
        uint64_t upload_session_gen, int timeout_ms, ExceptionSink* xsink) {
    if (!created_file) {
        return;
    }
    auto append_partial_note = [&]() {
        if (xsink && *xsink) {
            xsink->appendLastDescription("; failed to remove partial remote file '%s': a partial file may remain",
                file.c_str());
        }
    };

    // Never unlink on a different SFTP connection (e.g. if a stream callback or another thread disconnected
    // and reconnected the client while m was released); a new transfer may have created the same path there.
    if (!sftp_session || !ssh_session || sftp_session_gen != upload_session_gen) {
        append_partial_note();
        return;
    }

    // Check cancellation without disturbing the caller's original exception
    {
        ExceptionSink cancel_sink;
        if (qore_check_cancel(&cancel_sink, "SFTPClient::cleanupPartialUpload")) {
            cancel_sink.clear();
            if (qh) {
                qh.closeForDisconnect(0);
            }
            append_partial_note();
            return;
        }
    }

    if (timeout_ms == 0) {
        if (qh) {
            qh.closeForDisconnect(0);
        }
        append_partial_note();
        return;
    }

    // Bound cleanup even when timeout_ms < 0 (infinite wait) so a silent server cannot hang cleanup indefinitely.
    const int cleanup_budget_ms = timeout_ms < 0 ? 5000 : timeout_ms;
    auto start = std::chrono::steady_clock::now();
    auto remaining_ms = [&]() -> int {
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        return elapsed >= cleanup_budget_ms ? 0 : (int)(cleanup_budget_ms - elapsed);
    };

    // Close the open SFTP handle first within the cleanup budget
    if (qh) {
        qh.closeForDisconnect(remaining_ms());
    }

    if (!sftp_session || !ssh_session) {
        append_partial_note();
        return;
    }

    // Unlink the partial remote file created by this call within the remaining cleanup budget
    ExceptionSink cleanup_xsink;
    int rc;
    bool unlink_aborted = false;
    while ((rc = libssh2_sftp_unlink_ex(sftp_session, file.c_str(), file.size())) == LIBSSH2_ERROR_EAGAIN) {
        {
            ExceptionSink cancel_sink;
            if (qore_check_cancel(&cancel_sink, "SFTPClient::cleanupPartialUpload")) {
                cancel_sink.clear();
                unlink_aborted = true;
                break;
            }
        }
        int rem = remaining_ms();
        if (rem == 0) {
            unlink_aborted = true;
            break;
        }
        if (serverClosedSftpUnlocked()
            || waitSocketUnlocked(&cleanup_xsink, SFTPCLIENT_TIMEOUT, "SFTPCLIENT-REMOVEFILE-ERROR",
                "SFTPClient::removeFile", rem, true)) {
            unlink_aborted = true;
            break;
        }
    }
    if (unlink_aborted) {
        // libssh2 retains in-flight unlink state on EAGAIN; tear down the lost connection
        // so subsequent calls on this client do not see a desynchronized SFTP session.
        closeLostConnectionUnlocked(0, nullptr, &cleanup_xsink);
    }
    cleanup_xsink.clear();

    if (unlink_aborted || !ssh_session || !sftp_session) {
        append_partial_note();
    } else if (rc < 0) {
        // Ignore NO_SUCH_FILE (already absent); otherwise note that a partial file may remain
        if (!(libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_SFTP_PROTOCOL
                && libssh2_sftp_last_error(sftp_session) == LIBSSH2_FX_NO_SUCH_FILE)) {
            append_partial_note();
        }
    }
}

// putFile(binary to put, filename on server, mode of the created file)
size_t SFTPClient::sftpPutFile(const char* outb, size_t towrite, const char* fname, int mode, int timeout_ms, ExceptionSink* xsink) {
    AutoLocker al(m);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::putFile", timeout_ms, xsink)) {
        return -1;
    }

    std::string file = absolute_filename(this, fname);

    BlockingHelper bh(this);

    QSftpHelper qh(this, "SFTPCLIENT-PUTFILE-ERROR", "SFTPClient::putFile", timeout_ms, xsink);

    bool created_file = false;
    if (!sftpOpenForUploadUnlocked(qh, file, mode, "putFile (open)", created_file)) {
        return -1;
    }
    const uint64_t upload_session_gen = sftp_session_gen;

    QoreSocketThroughputHelper th(socket, true);

    size_t size = 0;
    while (size < towrite) {
        size_t chunk = towrite - size;
        if (chunk > QSSH2_SFTP_WRITE_CHUNK_SIZE) {
            chunk = QSSH2_SFTP_WRITE_CHUNK_SIZE;
        }
        // issue #2633: if libssh2_sftp_write() returns less than the buffer size, then we have to keep sending that data
        // and cannot change the transfer buffer: https://www.libssh2.org/libssh2_sftp_write.html
        // Chunking to QSSH2_SFTP_WRITE_CHUNK_SIZE (256 KiB) keeps pipelined writes well below the SSH channel
        // window (2 MiB in OpenSSH) so an early write failure does not leave a half-sent SSH_FXP_WRITE packet
        // stalling handle close, while still allowing libssh2 to pipeline ~8-9 packets per RTT.
        size_t total = 0;
        while (total < chunk) {
            ssize_t rc;
            while ((rc = libssh2_sftp_write(*qh, outb + size + total, chunk - total)) == LIBSSH2_ERROR_EAGAIN) {
                if (qh.waitSocket()) {
                    sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
                    return -1;
                }
            }
            if (rc < 0) {
                qh.err("libssh2_sftp_write(" QLLD ") failed while writing '%s', total written: " QLLD
                    ", total to write: " QLLD, chunk - total, file.c_str(), size + total, towrite);
                sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
                return -1;
            }
            total += rc;
        }
        size += total;
    }
    assert(size == towrite);

    th.finalize(size);

    int rc = qh.close();
    if (rc || *xsink) {
        if (!*xsink && rc && rc != LIBSSH2_ERROR_EAGAIN) {
            qh.err("libssh2_sftp_close_handle() returned an error while closing '%s'", file.c_str());
        }
        sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
        return -1;
    }

    return (int64)size; // the bytes actually written
}

// transferFile(local path, filename on server, mode of the created file)
int64 SFTPClient::sftpTransferFile(const char* local_path, const char* remote_path, int mode, int timeout_ms, ExceptionSink* xsink) {
    // check filesystem sandbox access for reading the local file
    {
        QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
        if (smh && !smh->checkFilesystemAccess(local_path, QSEC_READ, xsink)) {
            return -1;
        }
    }

    // open local file
    QoreFile f;
    if (f.open2(xsink, local_path))
        return -1;

    struct stat sbuf;
    if (fstat(f.getFD(), &sbuf)) {
        xsink->raiseErrnoException("FILE-STAT-ERROR", errno, "%s: fstat() call failed", local_path);
        return -1;
    }

    if (!mode)
        mode = sbuf.st_mode;

    size_t towrite = sbuf.st_size;

    AutoLocker al(m);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::transferFile", timeout_ms, xsink)) {
        return -1;
    }

    std::string file = absolute_filename(this, remote_path);

    BlockingHelper bh(this);

    QSftpHelper qh(this, "SFTPCLIENT-TRANSFERFILE-ERROR", "SFTPClient::transferFile", timeout_ms, xsink);

    bool created_file = false;
    if (!sftpOpenForUploadUnlocked(qh, file, mode, "transferFile (open)", created_file)) {
        return -1;
    }
    const uint64_t upload_session_gen = sftp_session_gen;

    SimpleRefHolder<BinaryNode> buf(new BinaryNode);
    // issue #2982: do not preallocate the binary buffer here; it will be managed in the QoreFile::readbinary() call below

    QoreSocketThroughputHelper th(socket, true);

    size_t size = 0;
    while (size < towrite) {
        size_t bs = towrite - size;
        if (bs > QSSH2_SFTP_WRITE_CHUNK_SIZE)
            bs = QSSH2_SFTP_WRITE_CHUNK_SIZE;

        if (f.readBinary(**buf, bs, xsink)) {
            sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
            return -1;
        }

        assert(buf->size());

        // issue #2633: if libssh2_sftp_write() returns less than the buffer size, then we have to keep sending that data
        // and cannot change the transfer buffer: https://www.libssh2.org/libssh2_sftp_write.html
        ssize_t total = 0;
        ssize_t rc;
        while (true) {
            while ((rc = libssh2_sftp_write(*qh, (const char*)buf->getPtr() + total, buf->size() - total)) == LIBSSH2_ERROR_EAGAIN) {
                if (qh.waitSocket()) {
                    sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
                    return -1;
                }
            }
            if (rc < 0) {
                qh.err("libssh2_sftp_write(" QLLD ") failed while writing '%s', total written: " QLLD
                    ", total to write: " QLLD, towrite - size, file.c_str(), size, towrite);
                sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
                return -1;
            }
            assert((size_t)rc <= (buf->size() - total));
            total += rc;
            assert((size_t)total <= buf->size());
            if ((size_t)total == buf->size())
                break;
        }
        size += total;
        buf->setSize(0);
    }

    th.finalize(size);

    int rc = qh.close();
    if (rc || *xsink) {
        if (!*xsink && rc && rc != LIBSSH2_ERROR_EAGAIN) {
            qh.err("libssh2_sftp_close_handle() returned an error while closing '%s'", file.c_str());
        }
        sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
        return -1;
    }

    return size; // the bytes actually written
}

int64 SFTPClient::sftpPut(InputStream *is, const char* remote_path, int mode, int timeout_ms, ExceptionSink* xsink) {
    AutoLocker al(m);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::put", timeout_ms, xsink)) {
        return -1;
    }

    std::string file = absolute_filename(this, remote_path);

    BlockingHelper bh(this);

    QSftpHelper qh(this, "SFTPCLIENT-PUT-ERROR", "SFTPClient::put", timeout_ms, xsink);

    bool created_file = false;
    if (!sftpOpenForUploadUnlocked(qh, file, mode, "put (open)", created_file)) {
        return -1;
    }
    const uint64_t upload_session_gen = sftp_session_gen;

    QoreSocketThroughputHelper th(socket, true);

    size_t size = 0;

    // allocate a buffer for reading on the heap (256 KiB, matching sftpPutFile/sftpTransferFile)
    std::unique_ptr<char[]> buf(new char[QSSH2_SFTP_WRITE_CHUNK_SIZE]);

    while (true) {
        int64 r;
        {
            StreamCallbackHelper callback(*this, qh);
            AutoUnlocker unlocker(m);
            r = is->read(buf.get(), QSSH2_SFTP_WRITE_CHUNK_SIZE, xsink);
        }
        // another operation may have used the session while the lock was released; the mode is set before any
        // return, so that the handle is also closed in non-blocking mode
        setBlockingUnlocked(false);
        if (*xsink) {
            sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
            return -1;
        }
        if (!qh) {
            xsink->raiseException("SFTPCLIENT-PUT-ERROR", "the session was closed while the input stream was read; "
                "total written: " QLLD " while writing '%s'", (int64)size, file.c_str());
            sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
            return -1;
        }
        if (r < 0 || r > QSSH2_SFTP_WRITE_CHUNK_SIZE) {
            xsink->raiseException("SFTPCLIENT-PUT-ERROR", "the input stream says that it read " QLLD " bytes, with a "
                "limit of %d; total written: " QLLD " while writing '%s'", r, QSSH2_SFTP_WRITE_CHUNK_SIZE,
                (int64)size, file.c_str());
            sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
            return -1;
        }
        if (!r) {
            break;
        }

        // issue #2633: if libssh2_sftp_write() returns less than the buffer size, then we have to keep sending that data
        // and cannot change the transfer buffer: https://www.libssh2.org/libssh2_sftp_write.html
        ssize_t total = 0;
        while (true) {
            ssize_t rc;
            while ((rc = libssh2_sftp_write(*qh, buf.get() + total, r - total)) == LIBSSH2_ERROR_EAGAIN) {
                if (qh.waitSocket()) {
                    sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
                    return -1;
                }
            }
            if (rc < 0) {
                qh.err("libssh2_sftp_write(" QLLD ") failed while writing '%s', total written: " QLLD,
                    r, file.c_str(), size);
                sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
                return -1;
            }
            total += rc;
            size += rc;
            if (total == r)
                break;
        }
    }

    th.finalize(size);

    int rc = qh.close();
    if (rc || *xsink) {
        if (!*xsink && rc && rc != LIBSSH2_ERROR_EAGAIN) {
            qh.err("libssh2_sftp_close_handle() returned an error while closing '%s'", file.c_str());
        }
        sftpCleanupPartialUploadUnlocked(qh, file, created_file, upload_session_gen, timeout_ms, xsink);
        return -1;
    }

    return size; // the bytes actually written
}

//LIBSSH2_SFTP_ATTRIBUTES
// return:
//  0   ok
// -1   generic error on libssh2 call
// -2   no such file
// -3   not connected to server
// gives the attrs in attrs argument back
int SFTPClient::sftpGetAttributes(const char* fname, LIBSSH2_SFTP_ATTRIBUTES *attrs, int timeout_ms, ExceptionSink* xsink) {
    assert(fname);

    AutoLocker al(m);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::stat", timeout_ms, xsink)) {
        return -3;
    }

    QSftpHelper qh(this, "SFTPCLIENT-STAT-ERROR", "SFTPClient::stat", timeout_ms, xsink);

    if (!fname || !fname[0]) {
        qh.err("no file given");
        return -2;
    }

    std::string file = absolute_filename(this, fname);

    BlockingHelper bh(this);

    // stat the file
    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "getAttributes (stat)");

        while ((rc = libssh2_sftp_stat(sftp_session, file.c_str(), attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket())
                return -3;
        }
    }

    if (rc < 0) {
        // check if the file does not exist
        if (libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_SFTP_PROTOCOL
            && libssh2_sftp_last_error(sftp_session) == LIBSSH2_FX_NO_SUCH_FILE)
            return -2;

        qh.err("libssh2_sftp_stat(%s) returned an error", file.c_str());
        return -1;
    }

    return 0;
}

int SFTPClient::sftpLGetAttributes(const char* fname, LIBSSH2_SFTP_ATTRIBUTES* attrs, int timeout_ms, ExceptionSink* xsink) {
    assert(fname);

    AutoLocker al(m);

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::lstat", timeout_ms, xsink)) {
        return -3;
    }

    QSftpHelper qh(this, "SFTPCLIENT-LSTAT-ERROR", "SFTPClient::lstat", timeout_ms, xsink);

    if (!fname || !fname[0]) {
        qh.err("no file given");
        return -2;
    }

    std::string file = absolute_filename(this, fname);

    BlockingHelper bh(this);

    // lstat the file (do not follow symlinks)
    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "lstat");

        while ((rc = libssh2_sftp_stat_ex(sftp_session, file.c_str(), file.size(), LIBSSH2_SFTP_LSTAT, attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket()) {
                return -3;
            }
        }
    }

    if (rc < 0) {
        // check if the file does not exist
        if (libssh2_session_last_errno(ssh_session) == LIBSSH2_ERROR_SFTP_PROTOCOL
            && libssh2_sftp_last_error(sftp_session) == LIBSSH2_FX_NO_SUCH_FILE) {
            return -2;
        }

        qh.err("libssh2_sftp_lstat(%s) returned an error", file.c_str());
        return -1;
    }

    return 0;
}

int SFTPClient::sftpSymlink(const char* target, const char* link_path, int timeout_ms, ExceptionSink* xsink) {
    assert(target && link_path);

    AutoLocker al(m);

    if (checkBusyUnlocked("SFTPClient::symlink", xsink)) {
        return -2;
    }

    QSftpHelper qh(this, "SFTPCLIENT-SYMLINK-ERROR", "SFTPClient::symlink", timeout_ms, xsink);

    if (!target || !target[0]) {
        qh.err("target argument is empty");
        return -3;
    }
    if (!link_path || !link_path[0]) {
        qh.err("link_path argument is empty");
        return -3;
    }

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::symlink", timeout_ms, xsink)) {
        return -2;
    }

    std::string tstr = absolute_filename(this, target);
    std::string lstr = absolute_filename(this, link_path);

    BlockingHelper bh(this);

    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "symlink");

        while ((rc = libssh2_sftp_symlink_ex(sftp_session, tstr.c_str(), tstr.size(),
                const_cast<char*>(lstr.c_str()), lstr.size(), LIBSSH2_SFTP_SYMLINK)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket()) {
                return -3;
            }
        }
    }

    if (rc < 0) {
        // capture the error state before the verification request below overwrites it
        int session_err = libssh2_session_last_errno(ssh_session);
        unsigned long sftp_err = libssh2_sftp_last_error(sftp_session);

        // work around a libssh2 defect that reports a successful SSH_FXP_SYMLINK as a failure.
        // libssh2 commit 2dae302 (the fix for CVE-2025-15661, PR #1717) rewrote the response parser in
        // sftp_symlink() and reads the status code of an SSH_FXP_STATUS response at the offset of the
        // request id, so a status of SSH_FX_OK is seen as the (non-zero) request id and reported as
        // LIBSSH2_ERROR_SFTP_PROTOCOL.  Upstream fixed this in commit 4ed26f5 (PR #1731), but that fix
        // is in no release yet, while distributions have backported the CVE fix alone into 1.11.1 -
        // and LIBSSH2_VERSION_NUM is identical in patched and unpatched builds, so an affected library
        // cannot be recognized from its version.  Because the real status is unavailable on such a
        // build, success and failure are indistinguishable from the return value, and the only way to
        // tell them apart is to ask the server what the link now points to.
        // Note that this affects the SSH_FXP_SYMLINK response only: SFTPClient::readlink() (and the
        // realpath call in sftpConnectUnlocked()) succeed with an SSH_FXP_NAME response, which the
        // rewritten parser reads correctly; on those paths an affected libssh2 only reports a
        // misleading status code for a genuine failure, which no code here depends on
        if (session_err == LIBSSH2_ERROR_SFTP_PROTOCOL && sftpSymlinkResolvesUnlocked(lstr, tstr, qh)) {
            return 0;
        }
        if (*xsink) {
            // the verification request failed with an exception of its own
            return -3;
        }

        qh.err(session_err, sftp_err, "libssh2_sftp_symlink(%s, %s) returned an error", tstr.c_str(),
            lstr.c_str());
    }

    return rc;
}

bool SFTPClient::sftpSymlinkResolvesUnlocked(const std::string& link_path, const std::string& target,
        QSftpHelper& qh) {
    char buff[PATH_MAX];
    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "symlink (verify)");

        while ((rc = libssh2_sftp_symlink_ex(sftp_session, link_path.c_str(), link_path.size(),
                buff, sizeof(buff) - 1, LIBSSH2_SFTP_READLINK)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket()) {
                return false;
            }
        }
    }

    if (rc < 0) {
        return false;
    }

    buff[rc] = '\0';
    return target == buff;
}

QoreStringNode* SFTPClient::sftpReadlink(const char* path, int timeout_ms, ExceptionSink* xsink) {
    assert(path);

    AutoLocker al(m);

    if (checkBusyUnlocked("SFTPClient::readlink", xsink)) {
        return nullptr;
    }

    QSftpHelper qh(this, "SFTPCLIENT-READLINK-ERROR", "SFTPClient::readlink", timeout_ms, xsink);

    if (!path || !path[0]) {
        qh.err("path argument is empty");
        return nullptr;
    }

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::readlink", timeout_ms, xsink)) {
        return nullptr;
    }

    std::string pstr = absolute_filename(this, path);

    BlockingHelper bh(this);

    char buff[PATH_MAX];
    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "readlink");

        while ((rc = libssh2_sftp_symlink_ex(sftp_session, pstr.c_str(), pstr.size(),
                buff, sizeof(buff) - 1, LIBSSH2_SFTP_READLINK)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket()) {
                return nullptr;
            }
        }
    }

    if (rc < 0) {
        qh.err("libssh2_sftp_readlink(%s) returned an error", pstr.c_str());
        return nullptr;
    }

    buff[rc] = '\0';
    return new QoreStringNode(buff);
}

int SFTPClient::sftpChown(const char* file, int uid, int gid, int timeout_ms, ExceptionSink* xsink) {
    assert(file);

    AutoLocker al(m);

    if (checkBusyUnlocked("SFTPClient::chown", xsink)) {
        return -2;
    }

    QSftpHelper qh(this, "SFTPCLIENT-CHOWN-ERROR", "SFTPClient::chown", timeout_ms, xsink);

    if (!file || !file[0]) {
        qh.err("file argument is empty");
        return -3;
    }

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::chown", timeout_ms, xsink)) {
        return -2;
    }

    std::string pstr = absolute_filename(this, file);

    BlockingHelper bh(this);

    // get current attrs
    LIBSSH2_SFTP_ATTRIBUTES attrs;
    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "chown (stat)");

        while ((rc = libssh2_sftp_stat(sftp_session, pstr.c_str(), &attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket()) {
                return -3;
            }
        }
    }

    if (rc < 0) {
        qh.err("libssh2_sftp_stat(%s) returned an error", pstr.c_str());
        return rc;
    }

    // set uid/gid
    attrs.flags = LIBSSH2_SFTP_ATTR_UIDGID;
    attrs.uid = uid;
    attrs.gid = gid;

    {
        QoreSocketTimeoutHelper th(socket, "chown (setstat)");

        while ((rc = libssh2_sftp_setstat(sftp_session, pstr.c_str(), &attrs)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket()) {
                return -3;
            }
        }
    }

    if (rc < 0) {
        qh.err("libssh2_sftp_setstat(%s) returned an error while changing ownership", pstr.c_str());
    }

    return rc;
}

#ifdef HAVE_LIBSSH2_SFTP_STATVFS
QoreHashNode* SFTPClient::sftpStatvfs(const char* path, int timeout_ms, ExceptionSink* xsink) {
    assert(path);

    AutoLocker al(m);

    if (checkBusyUnlocked("SFTPClient::statvfs", xsink)) {
        return nullptr;
    }

    QSftpHelper qh(this, "SFTPCLIENT-STATVFS-ERROR", "SFTPClient::statvfs", timeout_ms, xsink);

    if (!path || !path[0]) {
        qh.err("path argument is empty");
        return nullptr;
    }

    // try to make an implicit connection
    if (sftpEnsureConnectedUnlocked("SFTPClient::statvfs", timeout_ms, xsink)) {
        return nullptr;
    }

    std::string pstr = absolute_filename(this, path);

    BlockingHelper bh(this);

    LIBSSH2_SFTP_STATVFS st;
    int rc;
    {
        QoreSocketTimeoutHelper th(socket, "statvfs");

        while ((rc = libssh2_sftp_statvfs(sftp_session, pstr.c_str(), pstr.size(), &st)) == LIBSSH2_ERROR_EAGAIN) {
            if (qh.waitSocket()) {
                return nullptr;
            }
        }
    }

    if (rc < 0) {
        qh.err("libssh2_sftp_statvfs(%s) returned an error", pstr.c_str());
        return nullptr;
    }

    ReferenceHolder<QoreHashNode> ret(new QoreHashNode(hashdeclSftpStatVfsInfo, xsink), xsink);
    ret->setKeyValue("f_bsize", (int64)st.f_bsize, xsink);
    ret->setKeyValue("f_frsize", (int64)st.f_frsize, xsink);
    ret->setKeyValue("f_blocks", (int64)st.f_blocks, xsink);
    ret->setKeyValue("f_bfree", (int64)st.f_bfree, xsink);
    ret->setKeyValue("f_bavail", (int64)st.f_bavail, xsink);
    ret->setKeyValue("f_files", (int64)st.f_files, xsink);
    ret->setKeyValue("f_ffree", (int64)st.f_ffree, xsink);
    ret->setKeyValue("f_favail", (int64)st.f_favail, xsink);
    ret->setKeyValue("f_fsid", (int64)st.f_fsid, xsink);
    ret->setKeyValue("f_flag", (int64)st.f_flag, xsink);
    ret->setKeyValue("f_namemax", (int64)st.f_namemax, xsink);

    return ret.release();
}
#endif

void SFTPClient::doSessionErrUnlocked(ExceptionSink* xsink, QoreStringNode* desc) {
    if (ssh_session) {
        doSessionErrUnlocked(xsink, desc, libssh2_session_last_errno(ssh_session),
            libssh2_sftp_last_error(sftp_session));
        return;
    }

    xsink->raiseException(SSH2_ERROR, desc);

    // check if we're still connected: if there is data to be read, we assume it's the EOF marker and close the session
    int rc = waitSocketUnlocked(LIBSSH2_SESSION_BLOCK_INBOUND, 0);

    if (rc > 0) {
        printd(5, "doSessionErrUnlocked() session %p: detected disconnected session, marking as closed\n", ssh_session);
        disconnectUnlocked(true, 10, 0, xsink);
    }
}

void SFTPClient::doSessionErrUnlocked(ExceptionSink* xsink, QoreStringNode* desc, int err,
        unsigned long serr, const char* err_msg) {
    if (err == LIBSSH2_ERROR_SFTP_PROTOCOL) {
        desc->sprintf(": sftp error code %lu", serr);

        edmap_t::const_iterator i = sftp_emap.find((int)serr);
        if (i != sftp_emap.end())
            desc->sprintf(" (%s): %s", i->second.err, i->second.desc);
        else
            desc->concat(": unknown sftp error code");
    } else if (err_msg) {
        desc->sprintf(": ssh2 error %d: %s", err, err_msg);
    } else if (ssh_session) {
        desc->sprintf(": ssh2 error %d: %s", err, getSessionErrUnlocked());
    } else {
        desc->sprintf(": ssh2 error %d", err);
    }

    xsink->raiseException(SSH2_ERROR, desc);

    // check if we're still connected: if there is data to be read, we assume it's the EOF marker and close the session
    if (ssh_session) {
        int rc = waitSocketUnlocked(LIBSSH2_SESSION_BLOCK_INBOUND, 0);

        if (rc > 0) {
            printd(5, "doSessionErrUnlocked() session %p: detected disconnected session, marking as closed\n", ssh_session);
            disconnectUnlocked(true, 10, 0, xsink);
        }
    }
}

QoreHashNode* SFTPClient::sftpInfo(ExceptionSink* xsink) {
    AutoLocker al(m);
    ReferenceHolder<QoreHashNode> h(sshInfoIntern(hashdeclSftpConnectionInfo, xsink), xsink);
    h->setKeyValue("path", sftppath.empty() ? QoreValue() : new QoreStringNode(sftppath), xsink);
    return h.release();
}

void QSftpHelper::err(const char* fmt, ...) {
    // Capture libssh2 session error, message text, and SFTP error before closing the handle overwrites them.
    // Close into a temporary sink so a secondary close timeout/EOF cannot clobber the primary error.
    bool has_session = (client->ssh_session != nullptr);
    int session_err = has_session ? libssh2_session_last_errno(client->ssh_session) : 0;
    unsigned long sftp_err = client->sftp_session ? libssh2_sftp_last_error(client->sftp_session) : 0;
    std::string err_msg;
    if (has_session && session_err != LIBSSH2_ERROR_SFTP_PROTOCOL) {
        const char* raw_msg = client->getSessionErrUnlocked();
        if (raw_msg) {
            err_msg = raw_msg;
        }
    }
    if (sftp_handle) {
        ExceptionSink close_xsink;
        closeIntern(&close_xsink);
        close_xsink.clear();
    }

    va_list args;
    QoreStringNode* desc = new QoreStringNode;

    while (true) {
        va_start(args, fmt);
        int rc = desc->vsprintf(fmt, args);
        va_end(args);
        if (!rc)
            break;
    }

    if (has_session) {
        client->doSessionErrUnlocked(xsink, desc, session_err, sftp_err, err_msg.c_str());
    } else {
        client->doSessionErrUnlocked(xsink, desc);
    }
}

void QSftpHelper::err(int session_err, unsigned long sftp_err, const char* fmt, ...) {
    std::string err_msg;
    const char* err_msg_ptr = nullptr;
    if (client->ssh_session && session_err != LIBSSH2_ERROR_SFTP_PROTOCOL) {
        const char* raw_msg = client->getSessionErrUnlocked();
        if (raw_msg) {
            err_msg = raw_msg;
            err_msg_ptr = err_msg.c_str();
        }
    }
    if (sftp_handle) {
        ExceptionSink close_xsink;
        closeIntern(&close_xsink);
        close_xsink.clear();
    }

    va_list args;
    QoreStringNode* desc = new QoreStringNode;

    while (true) {
        va_start(args, fmt);
        int rc = desc->vsprintf(fmt, args);
        va_end(args);
        if (!rc)
            break;
    }

    client->doSessionErrUnlocked(xsink, desc, session_err, sftp_err, err_msg_ptr);
}

int QSftpHelper::closeIntern(ExceptionSink* close_xsink) {
    assert(sftp_handle);

    QoreSocketTimeoutHelper th(client->socket, meth);

    // close the handle
    int rc;
    while (client->mustRepeatUnlocked(rc = libssh2_sftp_close_handle(sftp_handle))) {
        bool eof = client->serverClosedSftpUnlocked();
        if (eof && close_xsink) {
            close_xsink->raiseException(errstr, "the server closed the SFTP channel in %s(); closing connection", meth);
        }
        if (eof || client->waitSocketUnlocked(close_xsink, SFTPCLIENT_TIMEOUT, errstr, meth, timeout_ms, true)) {
            // libssh2 retains the handle on EAGAIN: the transport is shut down, so that the next close observes EOF
            // and releases its handle state
            client->shutdownTransportUnlocked();
            do {
                rc = libssh2_sftp_close_handle(sftp_handle);
            } while (client->mustRepeatUnlocked(rc));
            sftp_handle = nullptr;
            client->disconnectUnlocked(true, 10, nullptr, close_xsink);
            break;
        }
    }
    sftp_handle = 0;

    return rc;
}

void QSftpHelper::closeForDisconnect(int disconnect_timeout_ms) {
    if (!sftp_handle) {
        return;
    }
    // without an exception sink: a timeout or an error of the wait is no error of the transfer; the disconnect then
    // goes on with the transport shut down
    client->releaseUnlocked([this] () { return libssh2_sftp_close_handle(sftp_handle); }, disconnect_timeout_ms);
    sftp_handle = nullptr;
}

bool QSftpHelper::serverClosedChannel() {
    if (!client->serverClosedSftpUnlocked()) {
        return false;
    }
    xsink->raiseException(errstr, "the server closed the SFTP channel in %s(); closing connection", meth);
    return true;
}

int QSftpHelper::waitSocket() {
    if (serverClosedChannel()) {
        client->closeLostConnectionUnlocked(timeout_ms, this, xsink);
        return -1;
    }
    if (client->waitSocketUnlocked(xsink, SFTPCLIENT_TIMEOUT, errstr, meth, timeout_ms, false, this))
        return -1;
    return 0;
}
