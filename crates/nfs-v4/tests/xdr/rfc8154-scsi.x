/*
 * This code was derived from RFC 8154.
 * Please reproduce this note if possible.
 */
/*
 * Copyright (c) 2017 IETF Trust and the persons
 * identified as authors of the code.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with
 * or without modification, are permitted provided that the
 * following conditions are met:
 *
 * - Redistributions of source code must retain the above
 *   copyright notice, this list of conditions and the
 *   following disclaimer.
 *
 * - Redistributions in binary form must reproduce the above
 *   copyright notice, this list of conditions and the
 *   following disclaimer in the documentation and/or other
 *   materials provided with the distribution.
 *
 * - Neither the name of Internet Society, IETF or IETF
 *   Trust, nor the names of specific contributors, may be
 *   used to endorse or promote products derived from this
 *   software without specific prior written permission.
 *
 *   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS
 *   AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
 *   WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 *   IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 *   FOR A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO
 *   EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 *   LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 *   EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 *   NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 *   SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 *   INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 *   LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 *   OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 *   IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
 *   ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 *      nfs4_scsi_layout_prot.x
 */

%#include "nfsv41.h"

enum pnfs_scsi_volume_type4 {
    PNFS_SCSI_VOLUME_SLICE  = 1,  /* volume is a slice of
                                     another volume */
    PNFS_SCSI_VOLUME_CONCAT = 2,  /* volume is a
                                     concatenation of
                                     multiple volumes */
    PNFS_SCSI_VOLUME_STRIPE = 3   /* volume is striped across
                                     multiple volumes */
    PNFS_SCSI_VOLUME_BASE   = 4,  /* volume maps to a single
                                     LU */
};

/*
 * Code sets from SPC-4.
 */
enum pnfs_scsi_code_set {
    PS_CODE_SET_BINARY     = 1,
    PS_CODE_SET_ASCII      = 2,
    PS_CODE_SET_UTF8       = 3
};

/*
 * Designator types taken from SPC-4.
 *
 * Other values are allocated in SPC-4 but are not mandatory to
 * implement or aren't logical unit names.
 */
enum pnfs_scsi_designator_type {
    PS_DESIGNATOR_T10      = 1,
    PS_DESIGNATOR_EUI64    = 2,
    PS_DESIGNATOR_NAA      = 3,
    PS_DESIGNATOR_NAME     = 8
};

/*
 * Logical unit name + reservation key.
 */
struct pnfs_scsi_base_volume_info4 {
    pnfs_scsi_code_set             sbv_code_set;
    pnfs_scsi_designator_type      sbv_designator_type;
    opaque                         sbv_designator<>;
    uint64_t                       sbv_pr_key;
};

struct pnfs_scsi_slice_volume_info4 {
    offset4  ssv_start;            /* offset of the start of
                                      the slice in bytes */
    length4  ssv_length;           /* length of slice in
                                      bytes */
    uint32_t ssv_volume;           /* array index of sliced
                                      volume */
};


struct pnfs_scsi_concat_volume_info4 {
    uint32_t  scv_volumes<>;       /* array indices of volumes
                                      that are concatenated */
};

struct pnfs_scsi_stripe_volume_info4 {
    length4  ssv_stripe_unit;      /* size of stripe in bytes */
    uint32_t ssv_volumes<>;        /* array indices of
                                      volumes that are striped
                                      across -- MUST be same
                                      size */
};

union pnfs_scsi_volume4 switch (pnfs_scsi_volume_type4 type) {
    case PNFS_SCSI_VOLUME_BASE:
        pnfs_scsi_base_volume_info4 sv_simple_info;
    case PNFS_SCSI_VOLUME_SLICE:
        pnfs_scsi_slice_volume_info4 sv_slice_info;
    case PNFS_SCSI_VOLUME_CONCAT:
        pnfs_scsi_concat_volume_info4 sv_concat_info;
    case PNFS_SCSI_VOLUME_STRIPE:
        pnfs_scsi_stripe_volume_info4 sv_stripe_info;
};

/* SCSI layout-specific type for da_addr_body */
struct pnfs_scsi_deviceaddr4 {
    pnfs_scsi_volume4 sda_volumes<>; /* array of volumes */
};

enum pnfs_scsi_extent_state4 {
    PNFS_SCSI_READ_WRITE_DATA = 0, /* the data located by
                                      this extent is valid
                                      for reading and
                                      writing. */
    PNFS_SCSI_READ_DATA      = 1,  /* the data located by this
                                      extent is valid for
                                      reading only; it may not
                                      be written. */
    PNFS_SCSI_INVALID_DATA   = 2,  /* the location is valid; the
                                      data is invalid.  It is a
                                      newly (pre-)allocated
                                      extent.  The client MUST
                                      not read from this
                                      space. */
    PNFS_SCSI_NONE_DATA      = 3   /* the location is invalid.
                                      It is a hole in the file.
                                      The client MUST NOT read
                                      from or write to this
                                      space. */
};

struct pnfs_scsi_extent4 {
    deviceid4    se_vol_id;         /* id of the volume on
                                       which extent of file is
                                       stored */
    offset4      se_file_offset;    /* starting byte offset
                                       in the file */
    length4      se_length;         /* size in bytes of the
                                       extent */
    offset4      se_storage_offset; /* starting byte offset
                                       in the volume */
    pnfs_scsi_extent_state4 se_state;
                                    /* state of this extent */
};

/* SCSI layout-specific type for loc_body */
struct pnfs_scsi_layout4 {
    pnfs_scsi_extent4 sl_extents<>;
                                   /* extents that make up this
                                      layout */
};


/* SCSI layout-specific type for lou_body */

struct pnfs_scsi_range4 {
    offset4      sr_file_offset;   /* starting byte offset
                                      in the file */
    length4      sr_length;        /* size in bytes */
};

struct pnfs_scsi_layoutupdate4 {
    pnfs_scsi_range4 slu_commit_list<>;
                                   /* list of extents that
                                    * now contain valid data.
                                    */
};
