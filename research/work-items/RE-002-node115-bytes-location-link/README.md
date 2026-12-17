# RE-002 · Rust bytes and h2 source locations

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison of eight existing registered FDEs from `ad44ac2fb4e44a55188ce134e288f31c3870ca89`. The source is the locked [sv1 harness](../RE-002-node115-thinlto-std-vendor-census/sv1/) with bytes 1.11.1, h2 0.3.26 and http 0.2.12. The original wave 2 and zforks census records and negative results remain unchanged.

| FDE starts | Method template | Original equal | Final equal |
| --- | --- | ---: | ---: |
| 0x1789ea0 | BytesMut::extend_from_slice | 141 | 185 |
| 0x17ab270 | Limit::remaining_mut | 43 | 51 |
| 0x152f970, 0x17678a0, 0x2b47750 | chunks_vectored, 608 bytes | 1,800 | 1,824 |
| 0x15315d0, 0x1767dd0, 0x2b77b30 | chunks_vectored, 636 bytes | 1,884 | 1,908 |
| Total | 25 relocation fields | 3,868 | 3,968 |

Rebuild the source and check complete unlinked body hashes, relocation kinds, addends, offsets and FDE extents. Use fixed helper code and unique GOT entries for panic, overflow and reserve helpers, including literal disambiguation for subtraction. Resolve memcpy from the import table. Repeated location descriptors use the source pathname, line, column and the dynamic RELATIVE pointer to the corresponding vendor or rustc path.

* The eight consecutive descriptors from the h2 framed reader through bytes_mut.rs line 1191 select the four extend locations. For Limit, two location runs survive. The preceding three compiler-produced Debug table layouts and pointer positions leave one.
* Both chunks_vectored source specializations share a location for enumerate.rs line 82 in the same codegen unit. Of 23 possible addresses, three have adjacent locations for the same HTTP header map or h2 framed writer. Their address order gives a one-to-one assignment to each of the two interleaved sets of three FDEs. Nearby RIP-relative references to the adjacent descriptors agree with this order independently for both sets. The reference scan clears all eight measured FDEs. The neighborhood rule is an inference about linker order. The full raw comparison tests it.
* The 636-byte sv1 specialization names bytes::Take. The zforks census names h2::Prioritized. Both have identical unlinked bytes and relocation layout. Retain both observations. Exact machine code alone does not determine a unique generic type, build graph, fork or version.

No measured relocation supplies an address. All 180 alternative descriptor substitutions disagree, and shifting each proposal by eight produces 25 mismatching bytes. The linked archive stores complete bodies without a mask. The separate partial report retains the field denominator. There is no whole-node or whole-dependency claim.
## Replay

Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root. Repeat with a different target directory. Neither the generated executable nor the captured node is executed.

```sh
set -e
packet=research/work-items/RE-002-node115-bytes-location-link
sv=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --manifest-path "$sv/Cargo.toml" --target "$target" --target-dir "$tmp/sv"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/sv/$target/release/deps"
```
