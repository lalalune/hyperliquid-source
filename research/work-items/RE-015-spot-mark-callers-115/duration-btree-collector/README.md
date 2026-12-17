# RE-015 #3909 • Duration promotion from ring to BTreeMap

Component constants, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8008bb260815776d0cba93b49077582931d50f75. Independent MIT
map.rs includes duration-collector's types and compile-only allocator.
Rust sysroot alloc/core MIT OR Apache-2.0. Standalone, no Cargo dependencies.

## Evidence

Change types: non-ui

Proof of change: duration-promotion-sort reported 435/418 bytes for
BTree collection and 302/262 for driftsort_main. ThinLTO with the
allocator model yields 417/418 and 262/262. The outstanding byte is
explained by binding the large-sort call through a slot.

The duration miss path at ELF VA 0x3cc851c compares the length to 63.
Above that bound it transfers four words, resets the ring to (0,8,0,0)
and calls 0x387e760 at 0x3cc855f. This ties src/node115-spot-mark-codec's
entry.rs take-and-collect operation to the following target sequence.

* 0x387e78c calls the 48-byte row collector at 0x3dcbe40, independently
  matched in duration-collector. Zero length returns an empty map.
* Length one skips sorting, 2..20 uses 0x4370010, and 21 or more calls
  via slot 0x64e9240 at 0x387e8ca. Its RELATIVE addend is 0x36f0d60.
  Thus successful promotion of a valid ring takes the last path.
* That callee selects 85 stack rows or heap scratch from 86 rows,
  and passes length <65 as the fifth argument at 0x36f0dfd. Among
  promotion sizes only 64 sets it. The direct destination is 0x3deffc0.
* On the nonempty path 0x387e7c2 requests 544 bytes for the initial
  leaf. 0x387e835 calls bulk_push at 0x353a200. The caller returns
  two map words and length. Normal and cleanup releases use 0x64df4a0.

Runtime logs: offline.log contains the caller slice, authenticated
duration-owners FDE ranges (exclusive ends), whole target disassemblies,
raw object symbols, placement fields and comparisons.

## Reproduce

From root with work/ present, Python 3.12.3, Capstone 5.0.7 detail,
GNU binutils 2.42, rustc 1.95.0 and its Linux x86-64 libLLVM 22.1.
Static only. No target or emitted object execution.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115
d=$p/duration-btree-collector
rustfmt --edition 2021 --check "$d/map.rs"
python3 -B "$d/check.py" | cmp - "$d/offline.log"
python3 -B "$p/duration-collector/compare.py" | cmp - "$p/duration-collector/offline.log"
cargo test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Test results: two builds agree. The stock 417-byte negative remains
in the log. backend.py re-emits the entire caller module using LLVM
PIC aggressive optimization, trap-unreachable and no-trap-after-noreturn.
The unchanged hidden control reproduces every stock symbol byte and
relocation destination (LLVM emits relaxable GOTPCRELX). For the second
trial check.py changes only the visibility of the single driftsort_main
declaration from hidden to default before code generation. The
nonlazybind attribute then gives FF15 via GOT instead of direct E8.
No instruction edits, padding, truncation, relaxation or masks. The
compiler determines all offsets. This is a target-informed linkage
hypothesis. Original crate boundaries and build flags remain unknown.

| Complete ELF FDE | Compiler input | Bytes | Raw differences | S-4-P fields | Placed differences |
|---|---|---:|---:|---:|---:|
|387e760..387e902|default visibility trial|418|34|9|0|
|36f0d60..36f0e66|stock ThinLTO|262|31|8|0|

Reject all 680 single-byte changes and two truncations. Observed
slots, direct destinations and unwind PLT are placement inputs.
No prediction of addresses, whole-program linkage, allocation behavior
or unwind metadata. The stock drift entry confirms existing foundation
node115-coll-w12-36f0d60 with no new credit. For controller review only,
consider the 418-byte rust-alloc window conditional on accepting the
explicit visibility model. No registry change or gate request.
Next identify a stock build reproducing that cross-module binding and
compare the specialized bulk_push descendant for the same row type.
