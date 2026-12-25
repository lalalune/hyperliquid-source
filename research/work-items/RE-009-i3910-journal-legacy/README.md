# RE-009 #3910 · Legacy bytecode analysis in the contract reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is whether Rust can reproduce both cleanup tests and every
operand of the REVM dependency called by the Storage contract decoder.
The component is `foundation` with dependency `vendored-crates`, following
the separate `Bytecode::new_legacy` constructor in the existing registry.
The [independent comparison](corroboration.json) reproduces the same 1,346
bytes as [the registered implementation](../../byte-windows/serialization-mod-dec24-storage-callees.json)
at `0x5bde030` (`node115-storage-callee-analyze-legacy-5bde030`).
Both placed bodies have SHA-256
`fea7a7cea0f4cec232b740c0d3305c67f7c382d937f753cd07d57669e4815a5b`.
Only that existing row contributes to coverage.

## Evidence

Change types: non-ui

Proof of change: The complete `0x5bde030..0x5bde572` FDE now agrees in
1,236/1,346 unlinked bytes and 1,202/1,202 bytes outside rustc's 36
four-byte relocation fields. Resolving those fields gives 1,346/1,346
bytes with zero masks. [Compiler records](compiler.json) and
[unlinked.bin](unlinked.bin) precede placement. The
[comparison](comparison.json) gives the raw differences, field values,
instruction bytes, targets, alternatives and unwind records. The
[placed body](placed.bin) has SHA-256
`fea7a7cea0f4cec232b740c0d3305c67f7c382d937f753cd07d57669e4815a5b`.

Test results: Two fresh Linux x86-64 builds and one using cached decoder
dependencies yielded identical unlinked bodies and compiler reports.
Each passed [five synthetic tests](cases.rs) on the published and adapted
libraries under the threshold setting. These check empty input, STOP,
DUPN/SWAPN/EXCHANGE tails, PUSH1 through PUSH32 with every truncation,
jump bits across byte boundaries, and reserved and unallocated empty
vectors. The static replay passed on Linux and macOS with regular Python
and `-O`. Only separately compiled synthetic tests ran.

Runtime logs: [Fresh build](first.log), [second fresh build](second.log),
[cached prerequisite build](cached.log) and [static replay](offline.log).
The Linux source checkout was `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

## The thirteen bytes

The [earlier REVM probe](../RE-002-node115-tokio-revm-legacy-probe/)
found the four analysis.rs panic references and a 13-byte residual in the
panic cleanup. Its archived object body remains the negative control.
The new [build](build.py) compiles the same public `revm-primitives` and
`revm-bytecode` 41.0.0 archives with rustc 1.95.0, overflow checks, two
bytecode codegen units and ThinLTO. It uses the
[contract decoder's](../RE-009-i3910-contract-decoder/) locked dependencies,
including alloy-primitives 1.7.3, bytes 1.11.1 and tikv-jemallocator 0.6.0.
The archive digests and [license notices](NOTICES) accompany the build.

In a private copy of bitvec 1.1.1, one expression in `BitVec::drop`
gains a capacity test. No REVM source changes. For the valid `BitVec<u8>`
allocation in this path, capacity zero has no allocation or elements to
release. A reserved vector may have zero length and positive capacity.
The guard uses capacity, preserving release of a reserved vector. The
pre-existing span test stays intact.

```rust
if self.capacity != 0 && self.bitspan != BitSpan::<Mut, T, O>::EMPTY {
```

The second variable is rustc's
`-Cllvm-args=-simplifycfg-branch-fold-threshold=0` at final link.

| bitvec source | LLVM threshold | Raw bytes equal | Non-field bytes equal |
| --- | --- | ---: | ---: |
| Published | Default | 1,223 | 1,189 |
| Published | 0 | 1,223 | 1,189 |
| Capacity guard | Default | 1,223 | 1,189 |
| Capacity guard | 0 | 1,236 | 1,202 |

The first three controls each reproduce the earlier unlinked body
byte-for-byte. The fourth changes precisely the prior residual offsets
`+0x4e5..+0x4f3`, excluding `+0x4ed`, with exclusive ends. The new unlinked
object loads capacity from `[rsp+0x30]` into RSI, tests it, then checks
R15 against sentinel 1. Either equality reaches `+0x51e`. Otherwise RDI
takes R15 and control jumps to `+0x516` to clear EDX before the
`_rjem_sdallocx` call at `+0x518`. The earlier pointer-first branch order
fails the new guard check. This establishes a source-level reproducer.
The original source edits, dependency versions and compiler settings
remain unknown.

## Operand and boundary evidence

The [link driver](capture.py) copies ThinLTO objects before passing the
link arguments unchanged to cc. [compiler.py](compiler.py) reads the
defining ET_REL section, full function, RELA records, helper templates,
method tables and unwind metadata with no node input. It resolves symbols
before omitting unstable numeric ThinLTO promotion suffixes. Location
comparisons use crate-relative filename suffixes, lines and columns.

[place.py](place.py) uses [the sibling packet's](../RE-009-i3910-journal-placement/)
ELF reader, erases this FDE's text, and rejects reads of the erased
interval. It predicts operands using [13 disjoint compiled witnesses](anchors.json),
other FDEs and ELF data. Only the final comparison reads this body.
Each field begins as four compiler zeros and receives the signed
little-endian value `destination − field VA − 4`. The 11 PC32, 4 PLT32
and 21 GOTPCREL operands account for all 110 raw mismatches.

* The decoder's indirect call at `0x391661d` and the constructor's call
  at `0x4325d0c` use `0x64e6d88`. Its RELATIVE addend is `0x5bde030`.
* The compiler's four REVM and two bitvec Location objects give one
  contiguous six-record run beginning at `0x64bf000`. This distinguishes
  four copies of the final `vec/api.rs` panic location. Both constants
  used by the capacity checks have unique read-only matches.
* The Bytes method shapes and 20 RELATIVE pointers identify the shared,
  even, odd and static tables. The separate conversion at `0x161cc70`
  picks `0x6403fc0` from 56 static-table candidates by referencing it
  alongside the three unique descriptors. Shared to_vec and to_mut have
  equal masked shapes. Their calls agree with the corresponding even and
  odd conversion methods and point to two distinct helpers.
* The formatter has two GOT aliases. Three other capacity checks using
  the same message and panic formatter all select `0x64df6c8`.
  `memcpy` and `memset` come from GLOB_DAT symbols, `_Unwind_Resume`
  from its JUMP_SLOT and PLT, and local runtime slots from RELATIVE records.
* The 51-byte Shared cleanup has a unique masked match at `0x161bbf0`.
  The 142-byte reserve template has 35. The nearest copy at `0x5bde690`
  also agrees with a prior linked probe, calls the preceding grow routine
  and references the expected error handler twice. Proximity is a
  placement hypothesis tested by both calls and the full comparison.
* The header-indexed FDE at `0x13c8c78` agrees in 84 bytes, its personality
  CIE at `0x103d604` in 32 bytes and the unique LSDA at `0x3fcedc` in 88
  bytes. No trailing unwind padding was discarded.

The verifier rejects 1,346 individual byte flips in text, 204 across
unwind records, four branch opcode/displacement changes, 36 shifted
destinations, 18 local GOT bypasses and 130 competing copy substitutions.
Callee templates keep their own masks. A single function match leaves
transitive callees, the production link graph, full Storage behavior and
whole-ELF identity open.

## Offline reproduction

Run from the repository root. Use Python 3.12 with pyelftools 0.33 and
Capstone 5.0.7 (also checked with 5.0.9 on macOS). Linux builds need
rustc 1.95.0, GNU cc/binutils, libclang and cached locked crates. Use new
scratch names for each run. The decoder's vendored RocksDB header lookup
requires its scratch folder directly under `work/`. A nested trial failed
at bindgen, and both fresh builds below use sibling directories.

```sh
p=research/work-items/RE-009-i3910-journal-legacy
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/place.py"
python3 -O -B "$p/place.py"
bash "$p/build.sh" work/lg-three
bash "$p/build.sh" work/lg-four
```

The cached run used `bash "$p/build.sh" work/lg-one work/normal-contract-decoder`
after the [journal placement build](../RE-009-i3910-journal-placement/build.sh)
with the `normal` prefix. All three runs check the dependency lock digest
and compare the regenerated body and compiler report to the packet.
