# RE-002 #3929 · Decimal Display precision padding on Linux x86-64 #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static ELF analysis only.

## Result for integration

The new candidate is **foundation / rust-alloc**, slice repeat instantiated by
rust_decimal at `0x5c461a0..0x5c46330`. The caller is already registered as
`node115-i11389-p20-decimal-display-5c449c0` under vendored-crates.
The base registry and its shards have no overlapping repeat row. Only the
400-byte callee is proposed for new coverage. No registry or gate changes.

| FDE start | bytes | raw equal | equal outside RELA | predicted RELA | residual differences |
|---|---:|---:|---:|---:|---:|
| 0x5c461a0 | 400 | 362 | 352/352 | 12/12 | 0 |
| 0x5c449c0 | 383 | 353 | 343/343 | 10/10 | 0 |

The [earlier harness](../RE-002-i11389-p20-decimal-display/) exposed a
repeat symbol at Display +122. Its default build gives a **411-byte**
repeat with two extra reserve argument loads. Changing only rust_decimal's
codegen unit count to two produces 400 bytes but leaves 15 differences
outside relocation fields near the doubling loop. Six reproduces both
functions, including the caller's previously archived object SHA-256.
In an exploratory sweep of 1–8, 10, 12, 14 and 16 units, one gave no separate
repeat definition in the inspected crate objects, three also missed on 15
bytes, 4/5/7/8/10 gave 411 bytes and 12/14 also fit outside relocations.
The replay retains the 16, 2 and 6 cases. This does not determine production
partitioning.

## Observed connection and interpretation

The six-unit object's Display PLT32 references the exact symbol defined by
the repeat object. Its first 58 bytes before the first relocation occur
once in target .text. The complete nonfield match independently places it.
The resulting displacement at the call at `0x5c44a39` is +0x1762.
The preceding literal is ASCII zero, length one. The other direct calls
bind the digit worker and join. Each definition is checked against its
registered peer outside its own four-byte relocations, as is repeat's
reserve helper. The callee handles a zero count, checks the product, allocates,
copies the initial slice, doubles via memcpy and copies any remainder.
The branch at +226 returns to +208. The LSDA covers reserve at +325
through +337 with cleanup at +367, including the conditional sized free
and unwind resume. The verifier checks both actual FDE ranges, local
branch boundaries and LSDA call-site ranges. It does not establish complete
CFI or exception runtime equivalence.

This matches the published 1.36.0 source in src/str.rs (precision above 28
returns the excess) and src/decimal.rs lines 2382–2384 (append that many
zeros). The inference applies when the caller requests excess precision.
Whether a particular node input requests it remains open.

## Placement and provenance

[verify.py](verify.py) checks the nine paths against
[the inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build provenance](../RE-002-build-provenance/provenance-115.json).
Both leave the version null. The inventory lists no rust_decimal fork.
The locked MIT rust_decimal 1.36.0 archive checksum is
`b082d80e3e3cc52b2ed634388d436fe1f4de6af5786cc2de9ba9737527bdf555`.
The public build uses default features off, arrayvec 0.7.6, num-traits
0.2.19, tikv-jemallocator 0.6.0, ThinLTO and overflow checks. This is
a compatible source set. A private fork or another version producing
these sections cannot be excluded.

For each field compare the signed target dword with S − 4 − P. No target
operand is used as S and no instructions are rewritten. Types 2, 4 and 9
are PC32, PLT32 and GOTPCREL. The data placements infer adjacency to
the unique combined strings ending in `Invalid decimal: empty0` and
`Internal error: divide by zerocapacity overflow`. The latter message
alone is ambiguous. The Location uses the source object's path relocation,
suffix, line 523 and column 50 and the target compiler's /rustc/ prefix.
GOT slots come from unique RELATIVE bindings to registered helper bodies
or the memcpy GLOB_DAT import. The unwind stub jumps to the named JUMP_SLOT.
Runtime import implementations and the peer functions' own relocations
are outside the two-row comparison.

## Offline replay from the repository root

Use the cached inputs of the existing harness, Linux x86_64 rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3 with pyelftools 0.32 and Capstone 5.0.7.
The initial cache fill used only `cargo +1.95.0 fetch --locked --manifest-path
research/work-items/RE-002-i11389-p20-decimal-display/harness/Cargo.toml`.
The offline check builds with two jobs and never runs either executable.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-rust-decimal-proof
make doctor
make verify
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[replay.sh](replay.sh) supplies the exact build commands and compares
[offline.log](offline.log) byte for byte. It retains scratch builds under
work/. The log includes object hex, ELF RELA, raw differences, predicted
fields and 24 rejected mutations of in-memory target slices, one opcode
and one low bit per displacement per function. This packet changes only
this explanation, replay, verifier, output and relative checksum manifest.
