# RE-002. BTree occupied entry removal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The four existing rust-alloc [Wave 3 candidates](../RE-002-i3929-harness-same-extent-wave3/)
improve from 890 direct bytes to 920 of 1,104. Each of the 30 corrected
bytes falls outside the original 46 four-byte fields. The remaining 184
bytes are those fields. No literal body is claimed.

| Native entry | Bytes | Direct before | Direct now | Tracking helper | Leaf helper |
| --- | ---: | ---: | ---: | --- | --- |
| `0x26dfaf0` | 240 | 190 | 192 | `0x1d604d0` | `0x1d5aa30` |
| `0x26e0340` | 240 | 176 | 192 | `0x1d5dbc0` | `0x1d5b770` |
| `0x26e06a0` | 384 | 341 | 344 | `0x1d5fa50` | `0x1d4cab0` |
| `0x26e0f10` | 240 | 183 | 192 | `0x1d64900` | `0x1d4a750` |

## Independent checks

[The probe](probe.rs) retains public `OccupiedEntry::remove_entry`
function pointers. All four selected bodies are compiler specializations
of that API. The archived candidates used the internal remove_kv
method. The comparison distinguishes their observed layouts, while
the exact inlining decisions and node key and value types stay unknown.

Each candidate uses full compiler STT_FUNC bytes and a full node FDE.
Both paths in rustc 1.95.0 match the exact node byte strings including
the compiler commit, the terminating zero and the 24-byte source
location records. The path pointers are separate relocation fields.

* `0x64376d0` points to `library/alloc/src/collections/btree/map/entry.rs`
  at line 614, column 42.
* `0x641fb30` points to `library/alloc/src/collections/btree/node.rs`
  at line 618, column 9. The associated 33-byte assertion at
  `0x5cd788` also matches.

Across the selected profiles, 23 compiler wrappers agree outside
fields. Seven also agree on the complete referenced tracking function
outside its fields. The [report](records.json) retains these trials,
rejected alternatives and both corresponding leaf calls. Tracking
helpers qualify in all four cases. The 3,385- and 2,694-byte leaf
functions qualify in the first two rows. The other leaves differ in
extent, 3,385 versus 941 and 3,062 versus 678 bytes. All four unwind
payload drops also differ in extent. Existing helper ownership is
unchanged. No caller result implies linked equivalence.

[The matrix](trials.tsv) covers all six builds. [Source bytes](bodies.bin)
are unmodified and every relocation operand remains zero. The verifier
rechecks the prior field boundaries and addends, each original
mismatch, all 1,104 single-byte mutations and every field redirection.

## Offline replay

Run on Linux x86-64 with Rust 1.95.0 and pyelftools 0.33. Use a fresh
build directory for each repeat. The [offline log](offline.log) records
the two compiler roots. The captured node and the probes stay unexecuted.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-btree-remove-layouts
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/btree-remove-layouts.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
