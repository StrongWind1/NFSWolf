/*
 * Copyright (c) 2010 IETF Trust and the persons identified
 * as authors of the code.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with
 * or without modification, are permitted provided that the
 * following conditions are met:
 *
 * o Redistributions of source code must retain the above
 *   copyright notice, this list of conditions and the
 *   following disclaimer.
 *
 * o Redistributions in binary form must reproduce the above
 *   copyright notice, this list of conditions and the
 *   following disclaimer in the documentation and/or other
 *   materials provided with the distribution.
 *
 * o Neither the name of Internet Society, IETF or IETF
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
 *
 * This code was derived from RFC 5664.
 * Please reproduce this note if possible.
 */

/*
 * pnfs_osd_prot.x
 */

%#include <nfs4_prot.x>

struct pnfs_osd_objid4 {
    deviceid4       oid_device_id;
    uint64_t        oid_partition_id;
    uint64_t        oid_object_id;
};

enum pnfs_osd_version4 {
    PNFS_OSD_MISSING    = 0,
    PNFS_OSD_VERSION_1  = 1,
    PNFS_OSD_VERSION_2  = 2
};

enum pnfs_osd_cap_key_sec4 {
    PNFS_OSD_CAP_KEY_SEC_NONE = 0,
    PNFS_OSD_CAP_KEY_SEC_SSV  = 1
};

struct pnfs_osd_object_cred4 {
    pnfs_osd_objid4         oc_object_id;
    pnfs_osd_version4       oc_osd_version;
    pnfs_osd_cap_key_sec4   oc_cap_key_sec;
    opaque                  oc_capability_key<>;
    opaque                  oc_capability<>;
};

enum pnfs_osd_raid_algorithm4 {
    PNFS_OSD_RAID_0     = 1,
    PNFS_OSD_RAID_4     = 2,
    PNFS_OSD_RAID_5     = 3,
    PNFS_OSD_RAID_PQ    = 4     /* Reed-Solomon P+Q */
};

enum pnfs_osd_targetid_type4 {
    OBJ_TARGET_ANON             = 1,
    OBJ_TARGET_SCSI_NAME        = 2,
    OBJ_TARGET_SCSI_DEVICE_ID   = 3
};

union pnfs_osd_targetid4 switch (pnfs_osd_targetid_type4 oti_type) {
    case OBJ_TARGET_SCSI_NAME:
        string              oti_scsi_name<>;

    case OBJ_TARGET_SCSI_DEVICE_ID:
        opaque              oti_scsi_device_id<>;

    default:
        void;
};

union pnfs_osd_targetaddr4 switch (bool ota_available) {
    case TRUE:
        netaddr4            ota_netaddr;
    case FALSE:
        void;
};

struct pnfs_osd_deviceaddr4 {
    pnfs_osd_targetid4      oda_targetid;
    pnfs_osd_targetaddr4    oda_targetaddr;
    opaque                  oda_lun[8];
    opaque                  oda_systemid<>;
    pnfs_osd_object_cred4   oda_root_obj_cred;
    opaque                  oda_osdname<>;
};

struct pnfs_osd_data_map4 {
    uint32_t                    odm_num_comps;
    length4                     odm_stripe_unit;
    uint32_t                    odm_group_width;
    uint32_t                    odm_group_depth;
    uint32_t                    odm_mirror_cnt;
    pnfs_osd_raid_algorithm4    odm_raid_algorithm;
};

struct pnfs_osd_layout4 {
    pnfs_osd_data_map4      olo_map;
    uint32_t                olo_comps_index;
    pnfs_osd_object_cred4   olo_components<>;
};

union pnfs_osd_deltaspaceused4 switch (bool dsu_valid) {
    case TRUE:
        int64_t     dsu_delta;
    case FALSE:
        void;
};

struct pnfs_osd_layoutupdate4 {
    pnfs_osd_deltaspaceused4    olu_delta_space_used;
    bool                        olu_ioerr_flag;
};

enum pnfs_osd_errno4 {
    PNFS_OSD_ERR_EIO            = 1,
    PNFS_OSD_ERR_NOT_FOUND      = 2,
    PNFS_OSD_ERR_NO_SPACE       = 3,
    PNFS_OSD_ERR_BAD_CRED       = 4,
    PNFS_OSD_ERR_NO_ACCESS      = 5,
    PNFS_OSD_ERR_UNREACHABLE    = 6,
    PNFS_OSD_ERR_RESOURCE       = 7
};

struct pnfs_osd_ioerr4 {
    pnfs_osd_objid4     oer_component;
    length4             oer_comp_offset;
    length4             oer_comp_length;
    bool                oer_iswrite;
    pnfs_osd_errno4     oer_errno;
};

struct pnfs_osd_layoutreturn4 {
    pnfs_osd_ioerr4             olr_ioerr_report<>;
};

union pnfs_osd_max_comps_hint4 switch (bool omx_valid) {
    case TRUE:
        uint32_t            omx_max_comps;
    case FALSE:
        void;
};

union pnfs_osd_stripe_unit_hint4 switch (bool osu_valid) {
    case TRUE:
        length4             osu_stripe_unit;
    case FALSE:
        void;
};

union pnfs_osd_group_width_hint4 switch (bool ogw_valid) {
    case TRUE:
        uint32_t            ogw_group_width;
    case FALSE:
        void;
};

union pnfs_osd_group_depth_hint4 switch (bool ogd_valid) {
    case TRUE:
        uint32_t            ogd_group_depth;
    case FALSE:
        void;
};

union pnfs_osd_mirror_cnt_hint4 switch (bool omc_valid) {
    case TRUE:
        uint32_t            omc_mirror_cnt;
    case FALSE:
        void;
};

union pnfs_osd_raid_algorithm_hint4 switch (bool ora_valid) {
    case TRUE:
        pnfs_osd_raid_algorithm4    ora_raid_algorithm;
    case FALSE:
        void;
};

struct pnfs_osd_layouthint4 {
    pnfs_osd_max_comps_hint4        olh_max_comps_hint;
    pnfs_osd_stripe_unit_hint4      olh_stripe_unit_hint;
    pnfs_osd_group_width_hint4      olh_group_width_hint;
    pnfs_osd_group_depth_hint4      olh_group_depth_hint;
    pnfs_osd_mirror_cnt_hint4       olh_mirror_cnt_hint;
    pnfs_osd_raid_algorithm_hint4   olh_raid_algorithm_hint;
};

enum pnfs_osd_cb_recall_any_mask {
    PNFS_OSD_RCA4_TYPE_MASK_READ = 8,
    PNFS_OSD_RCA4_TYPE_MASK_RW   = 9
};

