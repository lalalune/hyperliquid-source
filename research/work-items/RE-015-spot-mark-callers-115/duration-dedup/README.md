# RE-015 #3909 • Which rows does duration bulk insertion coalesce?

Constants, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f6d13bcbdc1e1dbbec7994c6ed7a92f74b757b6e. Static, offline only.

## Evidence

Change types: non-ui

Proof of change: duration-btree-collector stopped at the bulk insertion
edge. The two direct calls at ELF VAs 0x387e835 and 0x353a394 now bind
promotion through registered node115-rsc-353a200 to a complete matching
DedupSortedIter::next FDE at [0x3654490,0x365460f). The latter has no
entry at this base in research/byte-windows.json.

The outer tags must agree at 0x36545a4. For tag 1 the qword at +8
and byte at +1 must both agree (0x36545b5 and 0x36545bb). The scalar
path compares the second byte at 0x36544c0. Equal rows loop back for
a fresh candidate before emission, retaining the last value in a run.
The 32 payload bytes at +16 are copied without affecting equality.
Tag 2 marks end on output at 0x36545fc. State 3 selects a fresh read.
This supports the nested price-key model for the promotion in
src/node115-spot-mark-codec/src/entry.rs. Valid flat keys are unique,
so the duplicate path does not establish acceptance of corrupt input.

Runtime logs: offline.log includes full target disassembly, both caller
slices, symbol, object bytes, hashes and exact compiler options.

## Reproduce

From root with work/ present, Python 3.12.3, Capstone 5.0.7 detail,
binutils 2.42, rustc 1.95.0. No target or emitted object execution.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115/duration-dedup
python3 -B "$p/check.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
~~~

## Implementation and comparison

Test results: two independent stock builds of sibling map.rs with
collector.rs (MIT, sysroot MIT OR Apache-2.0, no Cargo dependencies)
agree on the entire 383-byte symbol and section. Zero raw differences,
no relocations or masks. All 383 one-bit flips, truncation and extension
rejected. 14 codec tests passed. The same build's bulk_push is 2100
bytes against 1459, so no aligned comparison of that parent here.

Controller candidate for rust-alloc only, no first-party credit or
gate request. Source type identity, payload meaning and original build
remain open. Next resolve the seven pending fields of the registered
bulk_push using independent callee and panic data evidence.
