# RE-001 · #11364 / #3929 · evm-rpc limiter unwind rebuild

Worker 43; static Linux x86-64 node #115 only. Target
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: do the independently authored, code-matched evm-rpc limiter
constructor and selector also reproduce their exception metadata?

## Findings

| Function, ELF VA range (exclusive end) | Body bytes | FDE bytes | Raw FDE differing bytes | LSDA bytes | Call sites |
| --- | ---: | ---: | ---: | ---: | ---: |
| init, `0x175ceb0..0x175d24e` | 926 | 76 | 10 | 60 | 8 |
| select, `0x175d250..0x175d4f2` | 674 | 84 | 10 | 52 | 7 |

Both complete FDEs match after zeroing only their CIE backward reference
(offset 4, width 4), initial-location displacement (8, 4), and LSDA
displacement (17, 4). Ranges, augmentation lengths and complete call-frame
programs including padding are equal. Raw FDEs are **not** equal.
The one shared 32-byte CIE matches after masking its four-byte indirect
personality-slot displacement at offset 19; those four bytes differ raw.
It has version 1, `zPLR`, code alignment 1, data alignment -8, and return
register 16. No CFA or range bytes are masked.

Both complete LSDA records, including action/specification bytes and three
trailing padding bytes each, are **raw equal**: 112/112 bytes, no masks.
There are 15 call sites. Each record has one action-bearing site with
filter chain `[-1]` and an empty exception specification; neither has a
positive type filter requiring an RTTI-slot comparison. The other action
values are zero. This resolves the previous packet's open exception-metadata
comparison for these two bodies; it does not recover runtime unwinding.

The object CIE refers through `DW.ref.rust_eh_personality` to an
`R_X86_64_64` relocation naming `rust_eh_personality`. The target CIE's
indirect slot is `0x64efa28`, with `R_X86_64_RELATIVE` addend `0x5cad7b0`.
The slot relocation is recorded, but that target function's semantic
identity with the rebuilt personality is **not established here**. The CIE
comparison is explicitly pointer-normalized, not a personality-body match.

## Binding and reproducibility

`measurements.json` preserves original/rebuilt record hex, every raw differing
byte offset/value, exact masks, target CIE/FDE/LSDA VAs, object section and
symbol identities, relocation records, parsed call sites/actions, input
hashes, compiler options and tool versions. The target `.eh_frame_hdr`
entries are checked against both FDE starts. Object FDE relocations must
name the same code sections as the freshly rebuilt matched bodies; their
LSDA relocations must name those symbols' exception-table sections.
The target LSDA bounds are the next FDE-referenced LSDA start, and both
bounded decoders must consume their complete record. All call-site ends
and nonzero landing pads are checked against the corresponding FDE range.

Code is rebuilt from the existing MIT reconstruction in
`RE-011-node115-evm-rpc-identity-batch-2/{harness,support}.rs` and
`src/evm-rpc/src/{permit_pools,limiter}.rs`. Nothing is copied from inferred
proprietary source or transplanted from captured bytes. The previous
packet's build and body comparator are reused without modifying it.
The two code bodies still match only outside 34 and 24 four-byte object
relocations (PC32/PLT32/GOTPCREL, addend -4), respectively; this is not a
new raw code equality claim.

From repository root:

```sh
p=research/work-items/RE-001-i11364-w43-evm-rpc-limiter-unwind
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

Default replay recompiles both functions, performs comparisons and controls,
and requires exact committed measurements. `--write` regenerates measurements
for explicit review. Builds use temporary directories under ignored `work/`
and CPU affinity restricted to at most two available CPUs. No target or
rebuilt executable is run. Exact rustc invocations, executed sequentially by
the reused builder in that temporary directory:

```sh
rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C codegen-units=1 --crate-type=rlib support.rs
rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C codegen-units=1 --extern support=libsupport.rlib --crate-name lim -C lto=thin -C save-temps harness.rs -o limbin
```

Toolchain: rustc 1.95.0 (`59807616e`, LLVM 22.1.2), Python 3.12.3,
pyelftools 0.33, binutils readelf 2.42. No dependencies are downloaded.
The full tool versions and all reused parser/build input digests are in
`measurements.json`. Source and parser files were unchanged against fetched
`origin/main` `5978c354e7b99cf9945660656bae326472edcff3` at inspection.
Base HEAD is `76541171d71dcb320ee65d29da27e3c779cacb59`.
`scope-check.json` records a bounded duplicate-work search: 249 files with
unwind/LSDA/exception path names on that origin revision, no occurrences
of either selected start address in hex or decimal. The old limiter packet
explicitly left exception metadata open. This search is not a global
unwind registry or an exhaustive absence proof.

## Evidence

- Change types: non-ui, static research; only this new packet is changed.
- Proof of change: two previously unverified evm-rpc exception-metadata
  comparisons now have fresh code-bound rebuilds: 0/2 raw-equal FDEs,
  2/2 pointer-normalized FDEs; 2/2 raw-equal LSDAs; one shared normalized CIE.
- Test results: `make doctor` and `make verify` passed. Doctor reports analysis ready,
  but exact rebuild not ready because whole-node build evidence is still missing. Default fresh replay
  is recorded in `checks.log`. Each function
  rejects an opcode change, shortened body and removed relocation, plus
  eight unwind/LSDA controls (CFI/call-site bit flips, truncated comparisons,
  range mutation and truncated record parsing): 22 rejected controls total.
- Runtime logs: `checks.log` contains offline validation only. No captured
  or rebuilt executable, service or chain action was executed.

## Limits and next step

This packet contributes two evm-rpc records, not issue completion, component
completion, new code coverage or whole-node equivalence. The shared CIE is
counted once, not once per FDE. Helper behavior, call destinations, allocator
identity, linked data and the personality implementation remain outside the
comparison. Existing source-location attributions are inherited as context;
the fresh acceptance here is body/FDE/LSDA binding. No shared registry,
catalogue or milestone gate was edited. Coordinator owns full-suite and
catalogue checks; no such pass is claimed here. This does not reinterpret
literal inventories, so `make reproduce` was not required.

Next: compare the remaining rebuilt evm-rpc functions' exception records and
independently bind the target personality implementation before claiming
semantic equivalence of the personality pointer.
