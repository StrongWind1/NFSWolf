<h1 align="center">onc-xdr</h1>

<p align="center">
  <strong>XDR (RFC 4506) codec: Pack/Unpack traits, opaque and list types, and length-hardened decoders for untrusted input.</strong>
</p>

<p align="center">
  <a href="https://github.com/StrongWind1/NFSWolf/actions/workflows/ci.yml"><img src="https://github.com/StrongWind1/NFSWolf/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/onc-xdr"><img src="https://img.shields.io/crates/v/onc-xdr.svg" alt="crates.io"></a>
  <a href="../../rust-toolchain.toml"><img src="https://img.shields.io/badge/edition-2024-informational" alt="Edition 2024"></a>
  <a href="../../Cargo.toml"><img src="https://img.shields.io/badge/msrv-1.100-informational" alt="MSRV 1.100"></a>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0"></a>
  <a href="https://docs.rs/onc-xdr"><img src="https://img.shields.io/docsrs/onc-xdr" alt="docs.rs"></a>
</p>

<p align="center">
  <a href="#usage">Usage</a> &bull;
  <a href="#api-reference">API reference</a> &bull;
  <a href="#codec-coverage">Codec coverage</a> &bull;
  <a href="#safety-and-hardening">Safety</a>
</p>

---

Part of the [NFSWolf](https://github.com/StrongWind1/NFSWolf) protocol stack.

Foundation crate of the protocol stack. It knows nothing about NFS, RPC, or sockets -- only how to turn Rust values into XDR bytes and back. Every protocol crate in the workspace (`onc-rpc-client`, `nfs-v2`, `nfs-v3`, `nfs-v4`, `nfs-mount`, `onc-rpcbind`) depends on it.

## Usage

```rust
use onc_xdr::{Opaque, Pack, Unpack, XdrCodec};

// Encode an opaque byte string: 4-byte length, the bytes, zero padding to a 4-byte boundary.
let data = Opaque::borrowed(b"hello");
let mut buf = Vec::new();
data.pack(&mut buf).unwrap();
assert_eq!(buf, [0, 0, 0, 5, b'h', b'e', b'l', b'l', b'o', 0, 0, 0]);

// Decode it back.
let (decoded, bytes_read) = Opaque::unpack(&mut buf.as_slice()).unwrap();
assert_eq!(decoded.as_ref(), b"hello");
assert_eq!(bytes_read, 12);

// Derive works on your own types.
#[derive(XdrCodec)]
struct MyArgs {
    file_id: u32,
    name: Opaque<'static>,
}

let mut buf = Vec::new();
MyArgs { file_id: 7, name: Opaque::borrowed(b"etc") }.pack(&mut buf).unwrap();
let (args, _) = MyArgs::unpack(&mut buf.as_slice()).unwrap();
assert_eq!((args.file_id, args.name.as_ref()), (7, &b"etc"[..]));
```

## API reference

| Type / Trait | Description |
| ------ | ------------- |
| `Pack` | Trait for encoding a value into XDR bytes |
| `Unpack` | Trait for decoding a value from XDR bytes |
| `XdrCodec` | Re-exported derive macro from `onc-xdr-derive` |
| `Opaque<'a>` | Variable-length opaque byte string (RFC 4506 sec. 4.10) |
| `List<T>` | Boolean-tagged linked list (RFC 4506 sec. 4.19) |
| `BoundedList<T>` | A `List` that refuses any element that would take its packed size past a cap |
| `Void` | Zero-byte type for procedures that take or return nothing |
| `Error` | Decode/encode error: I/O, invalid enum, bad length, oversized object |
| `Result<T>` | Type alias for `std::result::Result<T, Error>` |
| `read_bytes()` | Length-hardened read that caps pre-allocation at `PREALLOC_CAP` |
| `vec_with_capacity()` | Bounded `Vec::with_capacity` for wire-declared element counts |
| `pack_string()` / `unpack_string()` | XDR string helpers with padding |
| `write_pad()` / `skip_pad()` | Padding write/skip helpers |
| `string_packed_size()` | Compute the padded wire size of a string |
| `PREALLOC_CAP` | Maximum speculative reservation (1 MiB) |

## Codec coverage

Implements the full XDR encoding specified in [RFC 4506]: integers (`u32`, `u64`, `i32`, `i64`, `bool`), opaque data (variable and fixed-length), strings, optional-data (linked lists), discriminated unions, and structs. Primitive `Pack`/`Unpack` implementations cover `u32`, `u64`, `i32`, `i64`, `f32`, `f64`, `bool`, fixed-length `[u8; N]`, and `Vec<u32>`; strings go through `pack_string()` / `unpack_string()`.

## Safety and hardening

Every length and count on the wire is chosen by the peer. A four-byte header claiming 4 GiB costs the sender nothing but would cost the receiver the allocation (CWE-789 / CWE-770). The hardened alternatives in the `util` module are used throughout the protocol stack:

| Instead of | Use |
| --- | --- |
| `Vec::with_capacity(len)` then `read_exact` | `read_bytes(input, len)` |
| `Vec::with_capacity(count)` for an array | `vec_with_capacity(count)` |

`read_bytes` and `vec_with_capacity` each reserve at most `PREALLOC_CAP` bytes (1 MiB; for `vec_with_capacity` that is 1 MiB divided by the element size), regardless of what was declared, and both grow only as real data arrives. Honest inputs decode identically -- only the speculative reservation is bounded.

## Crate position

```text
onc-xdr-derive
  +-- onc-xdr              <-- this crate
       +-- onc-rpc-client
            +-- onc-rpcbind
            +-- nfs-mount
            |    +-- nfs-v2
            |    +-- nfs-v3
            +-- nfs-v4
```

## Provenance

Derived from [Vaiz/nfs3](https://github.com/Vaiz/nfs3) (Unlicense / public domain). See [NOTICE](NOTICE).

## License

[Apache License 2.0](../../LICENSE)

[RFC 4506]: https://www.rfc-editor.org/rfc/rfc4506
