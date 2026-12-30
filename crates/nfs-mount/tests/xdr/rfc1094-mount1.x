/*
 * MOUNT version 1, from RFC 1094 Appendix A (sections A.3 to A.5).
 *
 * RFC 1094 predates the XDR language of RFC 4506 and writes three things
 * that language does not have, so this file is a transcription and not an
 * extract: `struct *name { ... }` for a linked list (written here as a
 * structure and a pointer typedef, the way RFC 1813 section 5.2.2 writes
 * the same lists), a bare `unsigned` (here `unsigned int`), and a union
 * with no closing semicolon. Field names, field order and constants are
 * the RFC's.
 */

const MNTPATHLEN = 1024;

const MNTNAMLEN = 255;

const FHSIZE = 32;

typedef opaque fhandle[FHSIZE];

union fhstatus switch (unsigned int status) {
case 0:
    fhandle directory;
default:
    void;
};

typedef string dirpath<MNTPATHLEN>;

typedef string name<MNTNAMLEN>;

typedef struct mountbody *mountlist;

struct mountbody {
    name      hostname;
    dirpath   directory;
    mountlist nextentry;
};

typedef struct groupnode *groups;

struct groupnode {
    name   grname;
    groups grnext;
};

typedef struct exportnode *exportlist;

struct exportnode {
    dirpath    filesys;
    groups     groups;
    exportlist next;
};

program MOUNTPROG {
    version MOUNTVERS {
        void
        MOUNTPROC_NULL(void) = 0;
        fhstatus
        MOUNTPROC_MNT(dirpath) = 1;
        mountlist
        MOUNTPROC_DUMP(void) = 2;
        void
        MOUNTPROC_UMNT(dirpath) = 3;
        void
        MOUNTPROC_UMNTALL(void) = 4;
        exportlist
        MOUNTPROC_EXPORT(void)  = 5;
    } = 1;
} = 100005;
