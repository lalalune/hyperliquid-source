# RE-002 · Drop glue of a struct of L1Map-shaped fields (rust-core)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. Neither the captured binary nor the probe ran.

## Result

| Start | Bytes | Shape |
| --- | ---: | --- |
| 0x29f4540 | 908 | 5a49424aba |
| 0x2ca98e0 | 908 | 5a49424aba |

Both windows are one compiled body: `core::ptr::drop_in_place::<S29f4540>`
from the [probe](probe/main.rs). 1,696 of 1,816 bytes are raw-equal. The
other bytes are 32 relocation fields: 22 resolve to an equal destination
(jemalloc `sdallocx`, `_Unwind_Resume`, `panic_in_cleanup` from the
1.95.0 sysroot, and the out-of-line field drops in the cleanup pads, whose
compiled bodies equal the node bodies at the destinations). 10 are
`registered`: the calls to `alloc::collections::btree::map::IntoIter::dying_next`
reach the already registered windows 0x24465c0, 0x2444fa0 and 0x2446d20
(RE-002-node115-wave20-mono-link). The probe's own `dying_next`
instances are layout witnesses and do not compile to the node bodies;
[records.json](records.json) says so for each such field and the
[offline log](offline.log) shows the differences.

## Layout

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
