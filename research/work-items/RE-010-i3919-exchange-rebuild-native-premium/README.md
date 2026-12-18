# RE-010 #3919: native-layout funding premium caller

Component: exchange. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `75ac873a2a21732445f18a81b10253ae1b1e398e` (coordinator/w14).
New independent MIT Rust; static target inspection only. No target execution,
emulation, networking, shared-file edits or acceptance-gate request.

## New work and dependencies

The complete premium caller `0x44d9060..0x44d9504` had no registered compiled
candidate in the root registry or its shards at this snapshot. The existing
`RE-006-node115-funding-premium-source` owns the typed logical calculation and
`RE-014-funding-premium-115` owns its earlier static discovery. This packet
credits those results and adds a **complete-body compiler comparison of a new
native-layout caller candidate**, including physical metadata/map/set accesses,
caller-visible partial output writes and explicit external helper boundaries.
It does not repeat or restore the previous native-rate recovery.

`inputs.json` preserves the exact exchange component record, empty seed record,
target digest, base and focused registry-query result. No registered source is
modified: the existing premium crate is pinned by its earlier packet manifest.
The candidate is entirely packet-local, uses only Rust's installed standard
library, and needs no Cargo manifest, registry package or new top-level crate.
Existing packets are context only; replay does not import their sources or tools.

## Replay

From the repository root, with Python 3.12, pyelftools, Capstone 5.0.7,
binutils 2.42 and installed Rust 1.95.0:

```sh
python3 research/work-items/RE-010-i3919-exchange-rebuild-native-premium/replay.py
(cd research/work-items/RE-010-i3919-exchange-rebuild-native-premium && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --check research/work-items/RE-010-i3919-exchange-rebuild-native-premium/{recovery,check}.rs
git diff --check
```

No arguments are required. `--record` regenerates reviewed records while still
running every input, mutation, fixture and compiler check; default replay
requires byte-identical evidence. The script authenticates the full target,
parses actual `.eh_frame` FDEs and PT_LOAD mappings, and runs only freshly
compiled independent Rust. Temporary builds are under ignored `work/` and
removed afterward. Builds run sequentially, at most one rustc build at a time.
Exact flags, compiler identity, fixture digests and results are in `report.json`.

## Original evidence and recovered boundary

All addresses are unrebased ELF virtual addresses; end addresses are exclusive.
The entire 1,188-byte FDE decodes to 274 instructions. `target.hex` retains the
complete body; `observations.tsv` contains only selected instruction rows.
All direct CFG branch destinations are checked against actual instruction
boundaries. The caller FDE `0x24e5d00..0x24e5f87` calls through slot `0x64e5f70`
at `0x24e5e57`. The slot's on-disk word is zero; its `R_X86_64_RELATIVE` addend
is `0x44d9060`. This is a focused caller check, not a whole-ELF xref census.

The candidate preserves six input registers and a returned output pointer, with
three output words. Absence writes only word +8, leaving +0/+16 untouched.
It reads mode at owner +0x168, validates quotient/remainder metadata selection,
uses 32-byte market rows and decimal byte +0x1d, then performs native empty,
single-entry and multi-entry notional override selection. Map entries are
24 bytes, with key +8 and value +16. A successful probe index must be below
the captured length, and only the low bit of its tag denotes presence.

Both book calls occur before either result is tested. Both receive a pointer to
the same selected notional, with side views book +0xa8/+0xc8. The decimal byte
is read again after both callbacks. The native u64 set walk uses key +8,
u16 length +0x62, child +0x68 and owner root/height +0x150/+0x158. It respects
active length, unsigned ordering and internal-node matches. Scaling, both
premium formulas, divide-by-100 before clamping, and all three success writes
are retained. Original nominal types and names are inferred, not recovered.

## Compiler and call-target comparison

Two sequential rustc 1.95.0 edition-2024 object builds use `opt-level=3`,
`codegen-units=1`, default x86-64 CPU/unwind settings and a remapped source path.
They produce byte-identical objects. The complete candidate STT_FUNC is
**1,018 bytes / 231 instructions**, against **1,188 bytes / 274 instructions**.
First raw difference is offset 13. There is no normalization, clipping,
padding, transplanted instruction, aligned-byte score or identity credit.
`compiler.hex` is the unchanged full compiler body. Every relocation in its
function section is retained, with exact referred constant bytes and symbol
offsets; every original call and RIP-relative data reference is recorded.

| Candidate boundary | Original target | What remains open |
| --- | --- | --- |
| `premium_hash` | direct `0x47172c0` at `0x44d9172` | implementation and linked identity; fixture returns an opaque token |
| `premium_probe` | direct `0x3ed2180` at `0x44d9185` | physical index probing; fixture supplies presence/index |
| `premium_impact` | direct `0x46a6370`, calls at `0x44d91ec` and `0x44d9201` | physical book walk; fixture supplies two prices and checks arguments |
| `PREMIUM_ONCE`, `premium_once` | state `0x64f01d8`, slot `0x64df9f0` | only condition/call order retained; closure chain, vtable and callback ABI are not implemented |
| `premium_fault` | slots `0x64df830`, `0x64df848`, `0x64df620` | typed test faults replace three native panic ABIs/location objects |

The candidate's external calls use compiler relocations, including indirect
calls where the original uses direct calls. Candidate call instructions and
relocation symbols are reported separately. The original function has no body
relocations; its GOT/data dependencies do. Native helper closure, panic payloads,
Once state ownership, unwind equivalence and executable placement are not proven.
The wrapper and callback ABI differences are part of the extent mismatch, not
masked relocations.

## Tests and negative controls

7,688 synthetic fixtures pass independently at O0 and O3. Python binary64
reference results include all output words and the complete helper-event order.
Cases cover decimals 0..6 and invalid 7/255, metadata faults, zero oracle with
both Once states, both modes (including mode byte 255), missing and zero impacts,
u64 endpoints and conversion boundaries around 2^53/2^63, every override branch,
probe tag 3, out-of-range probe index, absence sentinels, stale keys beyond node
length, internal matches and searched paths of heights one and two. A callback
changes the decimal byte to test rereading, including a late decimal fault.
Earlier impact calls remain recorded on that fault.

Forty instruction-operand byte corruptions are rejected by semantic operand
checks with the outer body digest bypassed only for those in-memory negative
controls. Six reference mutants and four independently compiled Rust source
mutants must produce mismatches; counts are retained in `report.json`. Source
mutants short-circuit the second impact, clear absent output words, divide by
ten, or require tag exactly one. No mutation executes captured code.

Fixtures use synthetic native-layout buffers and selected tree paths, not Rust
BTreeSet allocation ownership. Unvisited child slots and complete tree occupancy
invariants are not validated. Arbitrary malformed pointers, cycles and invalid
node lengths are outside the unsafe candidate's preconditions. Floating-point
premises are ordinary nontrapping round-to-nearest-even arithmetic. Reference
agreement is not a native execution oracle or full ABI proof.

## Verification and remaining work

`make doctor verify` authenticates the artifact and imports, then fails at the
pre-existing packet digest mismatch for `../../../src/node115-base/src/l1_map.rs`.
That unrelated file is untouched. `make reproduce` passes for both inventories.
Full suite and catalogue checks remain coordinator-owned. Detailed command
outcomes and the initial replay failure are retained in `validation.txt`.
No full component or node identity claim is made. Next: reconstruct/link the
physical impact and lookup helpers with their native ABIs, then replace the
Once/panic contracts and investigate the complete-body codegen mismatch.
