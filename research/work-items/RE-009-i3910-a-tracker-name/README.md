# RE-009 / Issue #3910 — tracker name and empty branch in storage snapshots

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 652b00afe7. Static ELF virtual addresses. No captured program or
comparison executable ran.

## Evidence

What does the lower snapshot worker hash if the length write fails?
The [root dispatch](../RE-009-i3910-a-root-dispatch/records.json) places
slot 32 at state offset 0x3d40. Table 0x644b6b8 points to 0x26684d0,
which takes pointers at +0, +56 and +24 in that order. The three
RIP-relative loads at 0x26684dc, 0x26684f1 and 0x2668506 select the
tables in [records.json](records.json). The first two inputs correspond
to the name and zero-sized marker inferred by the
[tracker study](../RE-009-node115-vtg-record-root/README.md).

The name visitor rejects a branch with status 0. For a leaf the write
at 0x141a8e8 appends the little-endian byte length. With at most eight
bytes free the call at 0x141a937 handles the prefix. On error the
diagnostic and cleanup run, then 0x141a97b jumps to 0x141a8f4, the
payload capacity check. The payload is attempted even after failure.
Equality with free space again takes the fallback. A payload error also
logs and returns normally. The caller returns 4 at 0x141b62c. Marker
creation produces an empty vector, and visiting it requires an empty
branch. A leaf returns 1 and a nonempty branch returns 3.

## Independent comparison

The probe compiles `src/node115-db/src/tracker_name.rs` with the same
buffered BLAKE3 sink as the [scalar packet](../RE-009-i3910-a-root-scalars/README.md).
The first spelling with two inline error blocks gave 305 bytes and a
shared panic cleanup. Calling a common append function twice reproduced
the separate panic sites. Taking a string slice before checking the
variant swapped the order of the pointer loads in the 35-byte visitor.
The owned input defers that conversion until after the leaf check.

| FDE start | Function | Raw equal | Equal outside link fields |
| --- | --- | ---: | ---: |
| 0x141b610 | name visitor | 32/35 | 31/31 |
| 0x141a8c0 | length and payload | 261/311 | 247/247 |
| 0x14ceaa0 | marker constructor | 27/27 | 27/27 |
| 0x14ceac0 | marker visitor | 19/19 | 19/19 |

Only these four disjoint FDEs receive credit. All 17 four-byte PC32,
PLT32 and GOTPCREL fields come from the Rust ELF. No operands are
placed. The linked [excerpts](rebuilt.hex) include three uncredited
helpers. The verifier follows the direct call to the writer, both calls
via 0x64df4a8, both complete diagnostic literals at 0x44a79d, Display,
stderr, memcpy, all four error drops and the unwind paths. It selects
the error destructor by actual destination among two compiled copies.
It checks both descriptor layouts and method targets, CFI instructions
without terminal zero padding and LSDA through the type table base or
the end of the cleanup call sites.

The Rust name constructor is 376 bytes. The target uses a 6-byte thunk
at 0x141b600 via 0x64df4f8 to 0x141a020 (552 bytes). No constructor
or whole name vtable equivalence is claimed. The third input, records
map ownership, remains open. Next compare the tracker release at
0x2c904b0 to its independent ring and tree paths.

The [lower census procedure](../RE-009-i3910-a-snapshot-vectors/README.md)
with this shard on the base counts 103 disjoint FDEs / 55,992 bytes.
Three lack registry intervals, 0x25d3f20 (3,467), 0x2b2be60 (1,681)
and 0x2b7f5b0 (4,668). No registered lower storage extent mismatches.
This registry-dependent lower bound does not establish a denominator
or validate earlier operands. No gate change.

## Reproduce

From the repository root with Python 3.12 and rustc 1.95.0, use the
vendored locked dependencies. The edition 2021 probe uses ThinLTO,
16 codegen units, opt-level 3, checked overflow, tikv-jemallocator 0.6.0
and --emit-relocs. The [offline log](offline.log) includes Rust tests,
rebuild, byte mutations, wrong descriptors, GOT, literal and LSDA
controls. Link addresses may vary across checkouts. Both the archive
and fresh build are compared separately against #115.

```sh
p=research/work-items/RE-009-i3910-a-tracker-name
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_HOME=$PWD/work/storage-a/empty CARGO_TARGET_DIR=$PWD/work/storage-a/snapshot-vectors
for m in src/node115-db "$p" research/work-items/RE-009-i3910-a-root-scalars; do
  cargo +1.95.0 test --offline --locked --manifest-path "$m/Cargo.toml" -- --test-threads=1
done
python3 -B "$p/rebuild.py"
python3 -B -m unittest discover -s tests -p 'test_storage_a_*115.py' -v
python3 tools/byte_window_overlaps.py
```
