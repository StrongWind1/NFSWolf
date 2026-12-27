//! Integration tests for the `nfs-v4` crate.
//!
//! One test binary rather than one per file: it links once, and the shared
//! `oracle` module is checked for dead code across all of its callers.

#![allow(
    unused_crate_dependencies,
    unused_qualifications,
    missing_docs,
    missing_debug_implementations,
    missing_copy_implementations,
    unused_import_braces,
    unused_lifetimes,
    unused_results,
    unreachable_pub,
    single_use_lifetimes,
    trivial_casts,
    trivial_numeric_casts,
    elided_lifetimes_in_paths,
    explicit_outlives_requirements,
    variant_size_differences,
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::cargo,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::missing_asserts_for_indexing,
    let_underscore_drop,
    reason = "integration test  --  all lints suppressed per project policy"
)]

mod conformance_args;
mod conformance_attr;
mod conformance_cb;
mod conformance_pnfs;
mod conformance_res;
mod conformance_ssv;
mod e2e;
mod live;
mod mock;
mod oracle;
