# RE-001 #3929 — L1Map Debug at 0x4d99d80 and 0x4e03720

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 52a0d518d6. Static comparison only. Foundation owns the
hybrid container in src/node115-base/src/l1_map.rs. All 14 starts are in the
empty-attribution part of RE-001-node115-fde-residual-ledger-s3/residual.tsv.

## Evidence

The question was whether the apparent map formatters print the storage
variant. The existing derived Debug would expose Small or Large. These
bodies instead write a brace and walk a ring or a tree into a DebugMap.
Each row below is one complete .eh_frame FDE, using ELF VAs in hex.
The first five read the map through one extra pointer. Their compiled
symbols are core Debug for &T and are dependency-tagged. The remaining
nine compile as L1Map's own Debug. The inferred K/V sizes are in bytes.

| Start | Bytes | K/V | Tree next | Incoming reference |
| --- | ---: | --- | --- | --- |
| 4d99d80 | 535 | 8/128 | 5138500 | RELATIVE 64a1a38 |
| 4d9a080 | 535 | 8/128 | 5138500 | RELATIVE 64a1a58 |
| 4d9a2a0 | 535 | 8/216 | 513dd30 | RELATIVE 64b6c38 |
| 4d9adc0 | 535 | 8/216 | 513dd30 | RELATIVE 64b6c18 |
| 4d9b330 | 519 | 20/88 | 5135280 | lea 5940605 |
| 4e03720 | 535 | 20/42 | 51393e0 | lea 5a70acc |
| 4e03940 | 519 | 16/8 | 513e5d0 | RELATIVE 64a38b0 |
| 4e03b50 | 519 | 8/24 | 51364e0 | lea 5a38aec |
| 4e03ec0 | 519 | 8/8 | 51347f0 | call 4ecf2ec |
| 4e040d0 | 519 | 8/8 | 51347f0 | lea 59405d0 |
| 4e042e0 | 519 | 8/8 | 51347f0 | lea 5941340 |
| 4e044f0 | 519 | 8/8 | 51347f0 | call 4e3954f |
| 4e04700 | 519 | 8/8 | 51347f0 | call 4e39330 |
| 4e04910 | 519 | 8/8 | 51347f0 | call 4e39293 |

At 4e03940 the opening write at 4e03967 uses 46eadb ('{').
The neg/jno at 4e03984 tests the capacity niche 0x8000000000000000.
4e039ae handles empty and split spans. The increment at 4e03a91 is
24 bytes and the second field is at +16. The other branch calls
513e5d0 at 4e03ab5. Its leaf return at 513e7a1 scales the two indices
by 16 and 8. 4e03ad8 calls through the register loaded from 64e1ec0,
RELATIVE to 167e3c0 (core DebugMap::entry). The two reference vtables
64a1750 and 64a1690 hold methods 51ad0b0 and 5941120. The finish
path checks error and partial-entry flags before writing 46e84c ('}')
or calling panic_fmt via 64df6b8 to 1680e80. The 46-byte message at
46e84f and Location at 6407830 identify core/src/fmt/builders.rs
line 1201 column 13. All 14 share those literal and GOT destinations.
The time-lock monitor packet independently uses 4e03b50 as the issue
map formatter. The 4e03ec0 and 4e044f0 pair reverses the same two
reference vtables, consistent with inverse maps.

## Reproduce

From repository root on Linux with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0 (59807616e, LLVM 22.1.2).

```sh
D=research/work-items/RE-001-node115-l1map-debug
mkdir -p work
python3 "$D/census.py"
python3 "$D/register.py"
python3 tools/byte_window_overlaps.py
cargo +1.95.0 test --offline --locked -j 4 --manifest-path src/node115-base/Cargo.toml --lib
objdump -d -Mintel --start-address=0x4e03940 --stop-address=0x4e03b47 artifacts/node/115/hl-node
make verify catalogue-check
```

To regenerate, run census.py --write then register.py --register and
make catalogue. Registration uses tools/register_census_delta.py and
routes just these ids to fp-foundation and dep-rust-core-02.
census.py applies debug.patch to a temporary copy and checks the input
and patched hashes. The module at 52a0d518d6 and the revision introduced
in 6adb67f248 (occupied entry insertion and an additional test) are both
accepted. Each has its own hash pair and must yield the same census.
The patch adds the formatter and its boundary test. The integrated
crate still uses derived Debug. The independent test binary runs once
via rustc --test. Both temporary comparison builds run

```sh
rustc +1.95.0 --edition=2024 -O -C overflow-checks=on -C lto=thin -C codegen-units=16 -C save-temps -C llvm-args=-inline-threshold=140 --out-dir "$out" "$out/probe.rs"
```

No probe execution. The default-threshold control omits only the last
-C option. It produces 1135–1167 byte bodies, all wrong extents.
The threshold is a reproduction condition, not an observed build flag.

## Results and limitations

census.json retains the raw differences, boundaries, per-symbol relocations,
resolved operands, negative lengths and hashes. bodies.bin contains only
unmodified compiler FUNC sections. All 14 compare twice, 6,856/7,346
raw bytes equal, 6,842/6,842 outside nine 4-byte RELA fields per body
(PC32, PLT32, GOTPCREL, addend -4). Zero fully raw-equal functions.
Flipping byte zero fails comparison. Changing a vtable displacement
passes masking but fails the independent binding check. Patched tests cover
empty, wrapped and tree storage plus pretty formatting.

The 14 separate symbols have seven distinct unlinked byte strings. Each
symbol is selected by its own probe address relocation and has its own
pair of vtable relocations. The 21 distinct compiler vtables and target
tables agree in sharing, size, alignment and method slot. No masked body
is reused as a witness for a second start. The 4,687 foundation bytes
and 2,659 rust-core bytes count disjoint target extents only.

Type names in probe.rs are layout hypotheses. Vtable method bodies and
the dynamic writer remain unproved. All seven tree callees are registered
alloc Iter::next extents. Our own helper builds are 32 bytes shorter in
each case, leaving their exact build context unresolved. No helper credit
is added. FDE extent checks exclude padding and LSDA-bearing targets.
Unwind program, link placement, full callers, original types and whole
ELF identity remain open. No gate requested. Next compare the iterator
builds' first-leaf branch ordering against the wave20 sysroot witnesses.
