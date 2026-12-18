# RE-002 #3929 · REVM transient storage writer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored-crates dependency. Base e63905d80d plus
the [TLOAD comparison](../RE-002-revm-tload-context/). All addresses
are unrebased ELF VAs. Static comparison only. No gate change.

## Evidence

The direct call at 0x2994f0c in [TSTORE](../RE-002-revm-tstore-context/)
has bytes `e8 7f d4 fd ff` and enters the complete .text FDE
0x2972390..0x2972c20. [Earlier analysis](../RE-011-node115-transient-journal/)
traced the zero test and journal mutation. The previous TLOAD probe
produced a 2,200-byte writer. Its comparison stopped at the extent.

A library exposing both borrowed and owned EmptyDB transaction paths
and a binary referencing both give a complete 2,192-byte STT_FUNC for
revm-context 41.0.0 JournalInner::tstore. The probe uses the unchanged
Wave 7 manifest and lock, including alloy-primitives 1.6.1 with rand,
and three optional REVM configuration fields. Only the two new Rust
files in src are used as probe source. Two clean builds with eight
package codegen units reproduce identical code, relocation records and
CFI instructions (trailing zero padding ignored, no LSDA). Source and
target agree at 2,140 raw bytes and all 2,140 bytes outside the 13
four-byte RELA fields. Register the writer once alongside the transient
lookup. No new caller, helper or twin credit.

[records.json](records.json) preserves hashes, symbols, addends, raw
differences and CFI. The following checks resolve the target operands
separately from the masked comparison.

| Field offsets in decimal | Kind | Observation |
|---|---|---|
| 63, 340, 579, 2121 | GOTPCREL | Foldhash seed slot 0x64dfa78 points to 0x64ffe90 in .bss |
| 620, 640 | TPOFF32 | XOR and store use FS displacement -1400 for the per-hasher seed |
| 675, 687 | PC32 | Both halves of 0x6441bc8 agree, including a relative pointer to sixteen FF bytes at 0x450150 |
| 1280 | PC32 | Shuffle mask at 0x450790 matches the compiler's 16-byte constant |
| 1474 | GOTPCREL | 0x64e6cf0 points to [grow_one](../RE-002-node115-rawvec-layout-link/) at 0x43bc980 |
| 1961 | GOTPCREL | 0x64e6c90 points to reserve_rehash at 0x5be4ac0 |
| 2061 | GOTPCREL | 0x64e6d78 points to reserve_rehash at 0x5be16e0 |
| 2107 | GOTPCREL | 0x64e22e8 points to foldhash init_slow at 0x1770b40 |

The symbols actually called by the object reproduce 0x5be16e0 (1,039
of 1,083 raw) and 0x1770b40 (77 of 82 raw) outside their own fields,
including the FDE instruction checks. The other reserve is 1,831 bytes
versus 1,094 in #115. The [separate Wave 3 result](../RE-002-node115-hashbrown-revm-context-link/)
covers both reserves but cannot establish a common build here. The alloc
callee is referenced only. Its implementation is outside this packet.

## Controls and limits

One package codegen unit with all other settings held fixed yields
2,201 bytes. No slicing, padding or comparison credit for this control.
Each single-bit change at a fixed byte fails. All 52 changes within
fields survive masking. Omitting any field or shifting the target
one byte in either direction fails. The result supports the upstream
writer under this profile. Unique flags, graph, fork history, full
linkage, runtime seed, CIE identity, nested references and whole ELF
equivalence remain open. Next isolate the database reserve's inlining
under the Wave 3 dependency graph.

## Reproduce

Run at repository root with a fresh work/revm-journal. The build uses
rustc 1.95.0, opt-level 3, overflow checks and ThinLTO. The probe and
captured artifacts are never run. The pinned crates retain upstream
licenses. [offline.log](offline.log) includes input and output hashes.

```sh
set -e
p=research/work-items/RE-002-revm-journal-writer
wave=research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_evm_alloy_revm_crypto
cargo +1.95.0 fetch --locked --manifest-path "$wave/Cargo.toml" --target x86_64-unknown-linux-gnu
bash "$p/build.sh"
(
    rustc +1.95.0 -Vv
    sha256sum work/revm-journal/{Cargo.toml,Cargo.lock,src/*.rs}
    python3 "$p/compare_writer.py"
) >work/revm-journal/replay.log
cmp work/revm-journal/replay.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
python3 -m unittest tests.test_re11_transient_storage115 tests.test_audit_i3929_dep_coverage_wave4_115
make verify catalogue-check
```

Initial emission used compare_writer.py --write and register.py --apply
followed by make catalogue. The default replay checks the stored bytes
and records without overwriting them.
