# RE-015 #3909 • Consuming the duration ring before tree promotion

Component constants, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 617f6409c3198f489f75f72c30588a84aec588c5. Independent MIT
collector.rs plus sysroot alloc/core (MIT OR Apache-2.0), no Cargo graph.

## Evidence

Change types: non-ui

Proof of change: duration-promotion-sort recorded 478 versus 718 bytes.
Use the consuming iterator directly at the Rust boundary, fat LTO and
size-only allocation with sized release for alignment up to eight.
The allocator is a compile-only ABI model. It requires compatible malloc
and sdallocx from the same provider. No linking or execution.

At ELF VA 0x387e771 the BTree collector copies four deque words to
rsp+64, passes that address and rsp+24 at 0x387e78c and reads the
result length at rsp+40. The callee uses capacity, pointer, head and
length at +0,+8,+16,+24. It checks length against floor(isize::MAX/48),
allocates exactly 48 bytes per row or uses 8 for the empty pointer.
0x3dcbf10 copies the first contiguous run. The wrapped remainder uses
0x3dcbfb0 for up to three rows and 0x3dcc000 for groups of four.
Both exit and cleanup use the old capacity for sized release. This
supports length and order preservation before sorting for valid rings.
The nested price key and opaque payload are layout witnesses only.

Runtime logs: offline.log includes caller slice, complete FDE and file
offsets from duration-owners, object section, bindings and placed bytes.

## Reproduce

From root with work/ present, Linux x86-64, Python 3.12.3, Capstone
5.0.7 detail, GNU binutils 2.42, rustc 1.95.0. Static analysis only.

~~~sh
d=research/work-items/RE-015-spot-mark-callers-115/duration-collector
rustfmt --edition 2021 --check "$d/collector.rs"
python3 -B "$d/compare.py" | cmp - "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Test results: two independent object builds agree on the full symbol
and all five references. One complete FDE 0x3dcbe40..0x3dcc10e,
718 bytes, 20 raw differences, zero after four GOTPCREL and one PLT32
placement at observed slots and PLT (S-4-P). No masks. Reject all 718
one-byte changes and truncation. Controller candidate for rust-alloc
dependency placement only. No independent final layout, allocator
implementation, unwind metadata or full component gate claim.
Next compare the entire BTree collector at 0x387e760.
