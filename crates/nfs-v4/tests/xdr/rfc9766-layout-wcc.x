struct LAYOUT_WCC4args {
        stateid4        lowa_stateid;
        layouttype4     lowa_type;
        opaque          lowa_body<>;
};
struct LAYOUT_WCC4res {
        nfsstat4                lowr_status;
};
struct ff_data_server_wcc4 {
            deviceid4            ffdsw_deviceid;
            stateid4             ffdsw_stateid;
            nfs_fh4              ffdsw_fh_vers<>;
            fattr4               ffdsw_attributes;
};

struct ff_mirror_wcc4 {
            ff_data_server_wcc4  ffmw_data_servers<>;
};

struct ff_layout_wcc4 {
            ff_mirror_wcc4       fflw_mirrors<>;
};
