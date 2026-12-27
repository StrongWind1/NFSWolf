/*
 * This code was derived from RFC 5663.
 * Please reproduce this note if possible.
 */
/*
 * Copyright (c) 2010 IETF Trust and the persons identified
 * as the document authors.  All rights reserved.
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
 *      nfs4_block_layout_prot.x
 */

%#include "nfsv41.h"

struct pnfs_block_sig_component4 { /* disk signature component */
    int64_t bsc_sig_offset;        /* byte offset of component
                                      on volume*/
    opaque  bsc_contents<>;        /* contents of this component
                                      of the signature */
};

enum pnfs_block_volume_type4 {
    PNFS_BLOCK_VOLUME_SIMPLE = 0,  /* volume maps to a single
                                      LU */
    PNFS_BLOCK_VOLUME_SLICE  = 1,  /* volume is a slice of
                                      another volume */
    PNFS_BLOCK_VOLUME_CONCAT = 2,  /* volume is a
                                      concatenation of
                                      multiple volumes */
    PNFS_BLOCK_VOLUME_STRIPE = 3   /* volume is striped across
                                      multiple volumes */
};

const PNFS_BLOCK_MAX_SIG_COMP = 16;/* maximum components per
                                      signature */
struct pnfs_block_simple_volume_info4 {
    pnfs_block_sig_component4 bsv_ds<PNFS_BLOCK_MAX_SIG_COMP>;
                                   /* disk signature */
};


struct pnfs_block_slice_volume_info4 {
    offset4  bsv_start;            /* offset of the start of the
                                      slice in bytes */
    length4  bsv_length;           /* length of slice in bytes */
    uint32_t bsv_volume;           /* array index of sliced
                                      volume */
};

struct pnfs_block_concat_volume_info4 {
    uint32_t  bcv_volumes<>;       /* array indices of volumes
                                      which are concatenated */
};

struct pnfs_block_stripe_volume_info4 {
    length4  bsv_stripe_unit;      /* size of stripe in bytes */
    uint32_t bsv_volumes<>;        /* array indices of volumes
                                      which are striped across --
                                      MUST be same size */
};

union pnfs_block_volume4 switch (pnfs_block_volume_type4 type) {
    case PNFS_BLOCK_VOLUME_SIMPLE:
        pnfs_block_simple_volume_info4 bv_simple_info;
    case PNFS_BLOCK_VOLUME_SLICE:
        pnfs_block_slice_volume_info4 bv_slice_info;
    case PNFS_BLOCK_VOLUME_CONCAT:
        pnfs_block_concat_volume_info4 bv_concat_info;
    case PNFS_BLOCK_VOLUME_STRIPE:
        pnfs_block_stripe_volume_info4 bv_stripe_info;
};

/* block layout specific type for da_addr_body */
struct pnfs_block_deviceaddr4 {
    pnfs_block_volume4 bda_volumes<>; /* array of volumes */
};

enum pnfs_block_extent_state4 {
    PNFS_BLOCK_READ_WRITE_DATA = 0,/* the data located by this
                                      extent is valid
                                      for reading and writing. */
    PNFS_BLOCK_READ_DATA      = 1, /* the data located by this
                                      extent is valid for reading
                                      only; it may not be
                                      written. */
    PNFS_BLOCK_INVALID_DATA   = 2, /* the location is valid; the
                                      data is invalid.  It is a
                                      newly (pre-) allocated
                                      extent.  There is physical
                                      space on the volume. */
    PNFS_BLOCK_NONE_DATA      = 3  /* the location is invalid.
                                      It is a hole in the file.
                                      There is no physical space
                                      on the volume. */
};

struct pnfs_block_extent4 {
    deviceid4    bex_vol_id;       /* id of logical volume on
                                      which extent of file is
                                      stored. */
    offset4      bex_file_offset;  /* the starting byte offset in
                                      the file */
    length4      bex_length;       /* the size in bytes of the
                                      extent */
    offset4      bex_storage_offset;  /* the starting byte offset
                                      in the volume */
    pnfs_block_extent_state4 bex_state;
                                   /* the state of this extent */
};

/* block layout specific type for loc_body */
struct pnfs_block_layout4 {
    pnfs_block_extent4 blo_extents<>;
                                   /* extents which make up this
                                      layout. */
};

/* block layout specific type for lou_body */
struct pnfs_block_layoutupdate4 {
    pnfs_block_extent4 blu_commit_list<>;
                                   /* list of extents which
                                    * now contain valid data.
                                    */
};

/* block layout specific type for loh_body */
struct pnfs_block_layouthint4 {
    uint64_t blh_maximum_io_time;  /* maximum i/o time in seconds
                                      */
};

