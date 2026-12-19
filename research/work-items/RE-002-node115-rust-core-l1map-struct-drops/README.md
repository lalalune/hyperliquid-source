# RE-002 · Drop glue of a struct of L1Map-shaped fields (rust-core)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. Neither the captured binary nor the probe ran.

## Result

| Start | Bytes | Shape |
| --- | ---: | --- |
| 0x29f4540 | 908 | 5a49424aba |
| 0x2ca98e0 | 908 | 5a49424aba |
| 0x29f3ba0 | 1,093 | 4af2a50a76 |
| 0x29e4230 | 503 | 3df4562b60 |

The four windows are three compiled bodies from the [probe](probe/main.rs):
`drop_in_place::<S29f4540>` (both 908-byte copies), `drop_in_place::<S29f3ba0>`
and the drop of its 0x10 field, `Result<VecDeque<(u64, V80)>, BTreeMap<u64, V80>>`
(0x29e4230, called from the cleanup pad of 0x29f3ba0; it was on the
foundation-p05 part list and is registered here because the same probe
type produces it). 3,200 of 3,412 bytes are raw-equal. The other bytes are
55 relocation fields: 38 resolve to an equal destination (jemalloc
`sdallocx`, `_Unwind_Resume`, `panic_in_cleanup` from the 1.95.0 sysroot,
and out-of-line field drops whose compiled bodies equal the node bodies
at the destinations). 17 are `registered`: calls to
`alloc::collections::btree::map::IntoIter::dying_next` that reach the already
registered windows 0x24465c0, 0x2444fa0, 0x2446d20 and 0x244a820
(RE-002-node115-wave20-mono-link). The probe's own `dying_next` instances
are layout witnesses and do not compile to the node bodies;
[records.json](records.json) says so for each such field and the
[offline log](offline.log) shows the differences.

## Layout of 0x29f4540

The node body drops five fields in offset order. Each is a 32-byte value
whose first word is a `VecDeque` capacity with niche `i64::MIN` selecting a
``reeMap` (root, height, length). The entries are Copy, so a `VecDeque`
only frees its buffer (entry strides 16, 40, 0xb8, 16, 16 from the
deallocation sizes) and a map runs the inlined `IntoIter` drop loop. The
words at 0x40..0x58 and 0x78..0x80 are never touched: Copy data. The node
leaf layouts in the `dying_next` callees (`len` at 0xba, 0x1c2, 0x7f2,
parent at 0) fit these entry sizes. The probe reproduces that with
`Result<VecDeque<([u32; 2], V)>, `reeMap<[u32; 2], V>>` and
`#[repr(C)]` field order. These are layout-equivalent stand-ins, not the
node's real types, which are first-party L1Map state (the cleanup pads
call registered `L1Map` drops).

## Layout of 0x29f3ba0

The node drops the fields at 0x30, 0x50 and 0x70 first, then the field
at 0x10, and never touches 0x00..0x10. The three late fields are
`Option`s of the 32-byte map value (`i64::MIN + 1` is `None`) with
16-byte Copy entries. The field at 0x10 holds 0x88-byte entries with a
`String` at entry offset 0x58 (0x50 in the BTree value). Drop order
differs from offset order, so the struct is `repr(Rust)` and rustc chose
the order. Rustc puts the field with the largest niche first; for the
16 Copy bytes to come first they need a larger niche than the map value.
A Copy enum of two u64 variants (tag widened to 64 bits) gives exactly
the node offsets 0, 0x10, 0x30, 0x50, 0x70 (printed in the offline log by
`offset_of!` with --cfg layout); `[u64; 2]` or `u128` put the map
first in exploratory builds that are not logged here. This only says the
node field has a niche of that kind.

Two build devices matter. Without the three never-inlined
`into_iter().collect()` consumers, rustc calls `BTreeMap` drop out of
line and the body is much shorter (an exploratory build, not logged
here). With them, build.sh (1 and 16 codegen units) yields the matching
body. The consumers and `#[repr(C)]` are build devices, not claims
about the node.

## Reproduce

    research/work-items/RE-002-node115-rust-core-l1map-struct-drops/build.sh $TMPDIR/ls
    python3 research/work-items/RE-002-node115-rust-core-l1map-struct-drops/tools/packet.py \
        research/work-items/RE-002-node115-rust-core-l1map-struct-drops --rebuild --check --objects $TMPDIR/ls/objects

Writing the packet again needs `--write --lib SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/lib`
so that `panic_in_cleanup` resolves. `--check` alone needs only the node
binary and this packet and runs in `tests/test_rust_core_l1map_struct_drops_115.py`,
with one-bit flips every 17 bytes and a one-byte shift as controls.
