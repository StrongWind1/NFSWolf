/*
 * NFS version 2, from RFC 1094: the sizes of section 3.5, the basic data
 * types of section 2.3, and the arguments, results and procedure table of
 * section 2.2.
 *
 * RFC 1094 predates the XDR language of RFC 4506 and spreads its
 * definitions through its text, so this file is a transcription and not an
 * extract. It differs from the RFC's text in these ways and in no others:
 *
 *   - Order. The RFC uses the sizes of section 3.5 and the types of
 *     section 2.3 before it gives them, and opens section 2.2 with the
 *     procedure table. Here the sizes come first, then section 2.3, then
 *     the argument and result types of section 2.2 in the RFC's order, and
 *     the procedure table last, so that everything is declared before it
 *     is used.
 *   - A bare `unsigned` (readargs, writeargs, readdirargs, entry and the
 *     body of statfsres) is written `unsigned int`.
 *   - Section 2.2.18 writes `union statfsres (stat status)`, without the
 *     keyword `switch`. It is added.
 *   - The NFS_OK arm of readres (section 2.2.7) holds two declarations,
 *     `fattr attributes; nfsdata data;`, where the XDR language gives a
 *     union arm one. They are wrapped in a structure named `readok`, after
 *     the `diropok` and `readdirok` the RFC writes for the same purpose.
 *     The name is this file's and is not on the wire; the two fields and
 *     their order are the RFC's.
 *   - The signature the RFC repeats under each procedure's heading
 *     (`attrstat NFSPROC_GETATTR (fhandle) = 1;` and so on) is left out:
 *     the procedure table holds every one of them.
 *   - Indentation and blank lines are this file's.
 *
 * The RFC uses two types that it never defines: `nfscookie` (section
 * 2.2.17) and `nfsdata` (sections 2.2.7 and 2.2.9). They are not defined
 * here either; the tests supply them.
 *
 * Field names, field order and constants are the RFC's.
 */

/*
 * The maximum number of bytes of data in a READ or WRITE
 * request.
 */
const MAXDATA = 8192;

/* The maximum number of bytes in a pathname argument. */
const MAXPATHLEN = 1024;

/* The maximum number of bytes in a file name argument. */
const MAXNAMLEN = 255;

/* The size in bytes of the opaque "cookie" passed by READDIR. */
const COOKIESIZE  = 4;

/* The size in bytes of the opaque file handle. */
const FHSIZE = 32;

enum stat {
    NFS_OK = 0,
    NFSERR_PERM=1,
    NFSERR_NOENT=2,
    NFSERR_IO=5,
    NFSERR_NXIO=6,
    NFSERR_ACCES=13,
    NFSERR_EXIST=17,
    NFSERR_NODEV=19,
    NFSERR_NOTDIR=20,
    NFSERR_ISDIR=21,
    NFSERR_FBIG=27,
    NFSERR_NOSPC=28,
    NFSERR_ROFS=30,
    NFSERR_NAMETOOLONG=63,
    NFSERR_NOTEMPTY=66,
    NFSERR_DQUOT=69,
    NFSERR_STALE=70,
    NFSERR_WFLUSH=99
};

enum ftype {
    NFNON = 0,
    NFREG = 1,
    NFDIR = 2,
    NFBLK = 3,
    NFCHR = 4,
    NFLNK = 5
};

typedef opaque fhandle[FHSIZE];

struct timeval {
    unsigned int seconds;
    unsigned int useconds;
};

struct fattr {
    ftype        type;
    unsigned int mode;
    unsigned int nlink;
    unsigned int uid;
    unsigned int gid;
    unsigned int size;
    unsigned int blocksize;
    unsigned int rdev;
    unsigned int blocks;
    unsigned int fsid;
    unsigned int fileid;
    timeval      atime;
    timeval      mtime;
    timeval      ctime;
};

struct sattr {
    unsigned int mode;
    unsigned int uid;
    unsigned int gid;
    unsigned int size;
    timeval      atime;
    timeval      mtime;
};

typedef string filename<MAXNAMLEN>;

typedef string path<MAXPATHLEN>;

union attrstat switch (stat status) {
case NFS_OK:
    fattr attributes;
default:
    void;
};

struct diropargs {
    fhandle  dir;
    filename name;
};

union diropres switch (stat status) {
case NFS_OK:
    struct {
        fhandle file;
        fattr   attributes;
    } diropok;
default:
    void;
};

struct sattrargs {
    fhandle file;
    sattr attributes;
};

union readlinkres switch (stat status) {
case NFS_OK:
    path data;
default:
    void;
};

struct readargs {
    fhandle file;
    unsigned int offset;
    unsigned int count;
    unsigned int totalcount;
};

union readres switch (stat status) {
case NFS_OK:
    struct {
        fattr attributes;
        nfsdata data;
    } readok;
default:
    void;
};

struct writeargs {
    fhandle file;
    unsigned int beginoffset;
    unsigned int offset;
    unsigned int totalcount;
    nfsdata data;
};

struct createargs {
    diropargs where;
    sattr attributes;
};

struct renameargs {
    diropargs from;
    diropargs to;
};

struct linkargs {
    fhandle from;
    diropargs to;
};

struct symlinkargs {
    diropargs from;
    path to;
    sattr attributes;
};

struct readdirargs {
    fhandle dir;
    nfscookie cookie;
    unsigned int count;
};

struct entry {
    unsigned int fileid;
    filename name;
    nfscookie cookie;
    entry *nextentry;
};

union readdirres switch (stat status) {
case NFS_OK:
    struct {
        entry *entries;
        bool eof;
    } readdirok;
default:
    void;
};

union statfsres switch (stat status) {
case NFS_OK:
    struct {
        unsigned int tsize;
        unsigned int bsize;
        unsigned int blocks;
        unsigned int bfree;
        unsigned int bavail;
    } info;
default:
    void;
};

/*
 * Remote file service routines
 */
program NFS_PROGRAM {
    version NFS_VERSION {
        void
        NFSPROC_NULL(void)              = 0;

        attrstat
        NFSPROC_GETATTR(fhandle)        = 1;

        attrstat
        NFSPROC_SETATTR(sattrargs)      = 2;

        void
        NFSPROC_ROOT(void)              = 3;

        diropres
        NFSPROC_LOOKUP(diropargs)       = 4;

        readlinkres
        NFSPROC_READLINK(fhandle)       = 5;

        readres
        NFSPROC_READ(readargs)          = 6;

        void
        NFSPROC_WRITECACHE(void)        = 7;

        attrstat
        NFSPROC_WRITE(writeargs)        = 8;

        diropres
        NFSPROC_CREATE(createargs)      = 9;

        stat
        NFSPROC_REMOVE(diropargs)       = 10;

        stat
        NFSPROC_RENAME(renameargs)      = 11;

        stat
        NFSPROC_LINK(linkargs)          = 12;

        stat
        NFSPROC_SYMLINK(symlinkargs)    = 13;

        diropres
        NFSPROC_MKDIR(createargs)       = 14;

        stat
        NFSPROC_RMDIR(diropargs)        = 15;

        readdirres
        NFSPROC_READDIR(readdirargs)    = 16;

        statfsres
        NFSPROC_STATFS(fhandle)         = 17;
    } = 2;
} = 100003;
