# RE-010 #3917: native tail-sequence compiler recovery

Component allocation: bridge request ABI/word encoding, ethabi dependency role.
Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `1f0f5564caf627047973d7736eff1c40ec380767` (coordinator w15).
New/adapted source is MIT. Static target inspection only; authored fixtures run.
No signing, captured execution, network, registry changes or gate requests.

## Gap and ownership

The existing tail-dispatch packet leaves a 394-byte Rust candidate versus a
370-byte target. This packet closes that fresh compiler-body gap with a complete
370-byte candidate and all five switch entries. It does not rediscover the
previous three-pass semantics, size pair, head writer, or vendor census.
Reviewed bridge component paths, prior bridge-rebuild packets, focused vendor
window and empty seed record. `focused-inputs.json` pins the precise input records;
no whole registry, shared crate, historical Git object or prior packet is needed.
Existing registered source files and their manifest dependencies are untouched.
The independently authored candidate and adapted MIT oracle/driver live here.
Previous worker size-pair commit is not repeated despite absence from this snapshot.

## Evidence and implementation

All addresses are original ELF VAs. `target.json` and `observations.asm` record
full FDE `0x169e1d0..0x169e342` (file offset `0x169d1d0`), complete decoded CFG,
RIP references, helper hashes, switch table at `0x47b770` and direct caller
`0x169e445` in FDE `0x169e350..0x169e59b`. Replay authenticates the entire
artifact, parses actual FDEs and rechecks these observations. Analysis is bounded;
this is not a whole-binary xref census.

`dispatch.rs` preserves 32-byte normalized enum records and three passes:
checked head sum; head writes with checked tail-offset advancement including the
last child; then dynamic tails. Arrays emit their low-u32 count big-endian after
28 zero bytes and recursively append children. Empty input touches no output.
Valid enum discriminants, live finite trees and valid Rust Vec allocations are
preconditions. The fixture driver asserts enum and Vec field layouts with this
compiler. Invalid tags/pointers, cycles, allocation failure and stack exhaustion
are outside the tested domain.

The first pass uses iterator sum and the last uses `for_each`. A private function
preserves direct self-recursion. Four private forwarding functions keep explicit
Rust-ABI helper boundaries and reproduce direct calls. Growth is external, so
its register clobbers stay opaque. The array word write projects Vec fields
capacity/pointer/length; its wrapping length increment relies on valid allocation
bounds, which exclude usize::MAX. This is compiler-specific unsafe layout code,
not a portable safe replacement for Vec. The growth contract preserves length
and ensures capacity for one additional word.

Earlier experiments retained 360-byte (explicit first loop/local Vec growth),
346-byte (iterator sum/local growth), and 349-byte (external growth/last for-loop)
bodies. The final `for_each` gives the observed CFG/block layout. These are build
context observations, not claims about original source syntax. Initial replay
failed to resolve unnamed ELF section symbols; `validation.txt` preserves it.
The resolver now uses the symbol's actual section name, without omitting a check.

## Actual compiler comparison and unresolved bindings

rustc 1.95.0 (`59807616e`, LLVM 22.1.2), edition 2021, opt-level 3,
overflow-checks=yes, codegen-units=1. Builds run sequentially with fixed path
remaps. No Cargo dependencies or machine-specific library paths. One invocation
emits both object and rlib; the fixture executable links that rlib separately,
so driver helper definitions cannot optimize the compared candidate body.
Two fresh complete objects agree byte-for-byte.

`comparison.json` retains complete source/placed bytes, hashes and all 15 actual
ELF relocations (10 function, 5 table). Raw body agreement is 336/370 bytes;
after placement it is 370/370, with 20/20 table bytes separately. Only actual
PC32, PLT32 and GOTPCREL fields receive S + A - P. No masks, padding, trimming,
byte transplantation or hand-written assembly. The direct self-calls are already
resolved by rustc and unchanged.

Bindings are **conditional, target-derived**, not independently predicted:
head size `0x169e650`, tail size `0x169e6d0`, head writer `0x169e5a0`, raw writer
`0x169df80`; growth slot `0x64e2160 -> 0x169c890`; addition-panic slot
`0x64df520 -> 0x1681da0`; Location addresses `0x6408e48` and `0x6408e30`.
Replay checks their original call edges, dynamic relocations and helper hashes.
Private forwarding wrappers and exported entry are excluded from the matched
body; they are explicit test adapters, not matched native helper implementations.
Rebinding their call relocations proves the dispatcher conditional on those ABI
contracts, not adapter or callee equivalence. Source Location contents differ
and are not claimed identical. Unwind, allocator, panic text/location, transitive
helpers and whole-ELF identity remain open. Existing dependency attribution
remains: no new first-party ownership or new coverage denominator is asserted.

## Replay and controls

From repository root, no arguments:

```sh
python3 research/work-items/RE-010-i3917-bridge-rebuild-native-tail-sequence/replay.py
make doctor verify > work/bridge32-next/doctor-verify.log 2>&1
make reproduce > work/bridge32-next/reproduce.log 2>&1
git diff --check
```

Python 3.12, pyelftools and Capstone; rustc pinned by explicit `+1.95.0`.
Replay checks MANIFEST.sha256 before building and writes only ignored work/.
`--record` is solely the initial snapshot-generation mode.

2,259 fixtures include every class, empty/nested groups, capacities 0/1/64,
preserved nonempty prefixes, deterministic trees, u32 boundaries and 75 overflow
cases with exact partial-output/event ordering. Size-helper spies permit large
virtual sizes without giant allocations; raw/head spies test calls and arguments,
not integrated token encoding. Array lengths above u32 are statically observed,
not allocated. Five compiled mutants fail: little-endian count, missing count,
skipped raw tail, static-group tail recursion and wrapping offset. There are
391 target/table integrity controls and 362 source comparison controls: every
non-relocated source byte, both perturbation directions for every relocation
addend, and both truncated sections. These are static comparison controls, not
execution of mutated captured instructions.

Baseline make doctor succeeds; make verify fails on the pre-existing unrelated
manifest mismatch `../../../src/node115-base/src/l1_map.rs`. It is preserved,
not bypassed or repaired here. make reproduce passes. Full suite/catalogue are
coordinator-owned. No acceptance gate change is requested. Remaining integration
question: replace conditional helper boundaries with separately validated native
implementations while preserving this compiler body and output-vector contract.

The Vec field pointer is reacquired after the mutable growth-helper call.
Final Python/Capstone/pyelftools versions: 3.12.3 / 5.0.7 / 0.33.

Final no-argument replay passes at `/home/user/jobs/6` and
`/home/user/jobs/6/work/bridge32-next-isolated-final`. The latter contains only
this packet and the authenticated artifact. Python independently compares each
source/evidence file and the two fresh object hashes across paths. A separate
copy with one source alteration is rejected by the manifest before artifact
access. Both paths run all controls; none is disabled.
