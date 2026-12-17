# node115-bincode-container-codec

Independent Rust reconstruction of the container side of the private bincode fork
linked into Linux x86-64 `hl-node` #115
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Component: `serialization`.

- `decode_vec_with`: length-prefixed `Vec<T>` decoder. It charges
  `len * size_of::<T>()` against the configured limit, reserves at most
  `MAX_PREALLOCATION_BYTES / size_of::<T>()` elements, refunds one element before
  each element decoder call and returns the first element error unchanged.
- `claim_container_read`, `unclaim_bytes_read`: the limit accounting used above.
- The scalar codecs in the first part of `src/lib.rs` are the repository's earlier
  reconstruction and are kept verbatim.

Compiled-byte evidence: `research/work-items/RE-005-node115-bincode-vec-decode`
(15 `Vec<T>` decoder bodies and 3 `u8` decoder bodies of #115, equal outside
relocation fields). The element types of #115 are not recovered here; the bodies
depend on the element layout only.

```sh
cargo +1.95.0 test --offline --locked --release
```

This crate does not run, link or embed the captured binary. License: MIT.
