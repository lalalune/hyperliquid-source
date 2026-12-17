# RE-008 #3928: physical compact removal for unregister

Component: staking. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: `28db14324bba70fec04fd2692ad2adbec7958044` (coordinator/w12).
Static target inspection only; only newly compiled authored tests execute.

## New increment and overlap

`src/node115-validator-unregister/physical_removal.rs` implements the two
complete compact removal helpers as safe mutable byte views. It preserves
physical storage, stale spare rows, all returned bytes, descriptor head/length,
and exact miss-only output writes. This closes a different gap from the earlier
owned unregister/representation-transition implementation: that model removes
logical map entries without exposing the native buffer or output bytes.
The native preflight adapter only reads descriptors. Neither is repeated here.

The lifecycle-std-callees packet already compares both remove bodies, and
Wave-20 already covers both wrap-copy bodies. **No new byte coverage is claimed.**
The new compiler grounding follows each actual removal relocation into the
same object's complete wrap-copy definition and checks its nine memmove
relocations. It supports the new byte-view implementation without assuming
that a reference to a separately registered callee proves its composition.
The safe byte-view code itself is not claimed to have native code identity.

Inspected current source, relevant unregister and epoch packets, component
ownership, catalogue seeds, and all registry shards before choosing this gap.
`focused-records.json` retains exactly the four reviewed window records and
the empty seed record, rather than pinning a mutable whole registry. Source
changes are confined to the existing staking crate's new module. Like its
other native adapters, it is compiled directly by path in replay; crate-root
exports and integrated node wiring are not changed.

## Replay

From repository root, no arguments or networking:

```sh
python3 -B research/work-items/RE-008-i3928-staking-rebuild-physical-removal/replay.py
sha256sum -c research/work-items/RE-008-i3928-staking-rebuild-physical-removal/MANIFEST.sha256
```

Requires Linux x86-64, rustc 1.95.0 (59807616e), Python, Capstone 5.0.7,
pyelftools 0.33 and the two pinned repository ELF/FDE parsers. Full compiler
version/options and deterministic results are in `results.json`. No Cargo
dependency is added. Compilations run sequentially; semantic checks use two
codegen units. Temporary files and mutation diagnostics stay under ignored
`work/worker36-physical-removal/`. `--record` explicitly writes evidence;
ordinary replay checks it without changing tracked files.

`inputs.json` pins only the new implementation and the two parser files.
The manifest covers all packet files and the new Rust module. The probe adapts
the existing MIT lifecycle layout stand-ins; compiler-produced Rust alloc/core
retain the Rust project's MIT/Apache-2.0 terms. No private inferred source or
original instruction bytes are used as implementation input.

## Evidence and contract

Coordinates are original ELF VAs, ends exclusive. `original.tsv` holds the
four bounded bodies' original bytes and disassembly (1,850 bytes total).
Replay authenticates the whole target, derives actual FDEs, checks all 526
instructions decode and all internal direct branches land on boundaries,
and records the 36 direct CFG edges. There is no whole-node boundary census.

| Function | Complete FDE | Unregister caller | Raw equal | Equal outside actual relocations |
| --- | --- | --- | --- | --- |
| Validator remove | 0x4562050..0x4562184 | 0x3c3e2b9 | 305/308 | 304/304 |
| Timestamp remove | 0x4562190..0x456226a | 0x3c3e5d7 | 215/218 | 214/214 |
| Validator wrap-copy | 0x4577ce0..0x4577f16 | 0x456212e | 530/566 | 530/530 |
| Timestamp wrap-copy | 0x4575f60..0x4576256 | 0x4562238 | 722/758 | 722/722 |

The containing caller is FDE 0x3c3d480..0x3c3f412. Its full hash, two original
call instructions and each selected function's FDE/file offset/hash are retained.
Both removal object PLT32/-4 relocations name their own wrap-copy section.
All eighteen wrap-copy GOTPCREL/-4 relocations bind slot 0x64df568, verified
as R_X86_64_GLOB_DAT `memmove`. Exactly those twenty four-byte fields are
excluded from the qualified comparison. Raw compiler bytes are retained;
no code placement, byte transplantation, padding or truncation is used.
The external libc implementation and symbol interposition are not proved.

Established machine behavior expressed by the new module:

- Descriptor words are capacity, allocation address, head, length. The API
  preserves the allocation word as uninterpreted data and operates on caller-
  supplied byte storage; it does not dereference that word.
- `index >= length` returns before any capacity/head/storage read. Validator
  miss writes only eight bytes at output +24, value 1<<63; timestamp miss
  writes only output byte +44, value 2. Other output/header/storage bytes stay.
- On hit, copy the full 112- or 48-byte selected row before shifting. The
  suffix count is `length-index-1`; prefix wins equality. Prefix movement
  advances head modulo capacity, including singleton removal. Suffix movement
  leaves head unchanged. Both decrement length once and return every row byte.
- Ring moves are overlap-safe. The adapter uses directional row copies;
  the target's complete wrap-copy functions use memmove. Spare slots are not
  cleared. No allocation, element destructor or key comparison occurs here.

These are normal-return byte effects, not a native pointer ABI. Live views
require canonical head < capacity, length <= capacity and sufficient supplied
storage. Invalid successful-index views return local `Bounds` transactionally.
A miss intentionally precedes these host checks, matching the native branch
order. Byte fixtures are initialized opaque snapshots: pointer/niche bytes are
never fabricated as live Rust String/bool values or dereferenced. The returned
bool indicates index removal, not validation of an opaque row's discriminant.

## Positive and negative checks

Each of two builds passes **1,068,494 cases** (534,247 per row width). Capacities
0..20 and 31/32/33/63/64/65 cover every head, length and in-range index, two
nearby misses and u64::MAX. This includes full/empty/singleton rings, wrap seams,
every tie, both movement directions and the 32/64 transition boundaries without
claiming those larger compact states are reachable from every caller.

An immutable physical snapshot maps expected destination bytes independently
of in-place movement. A separate ordinary VecDeque oracle checks logical
contents and removed rows. Every physical slot, two trailing guard rows, all
output bytes and all four header words are checked. Repeated front/back/middle
removals reach empty for every head of a 65-slot ring. Additional controls
cover malformed successful-index extents with unchanged outputs and misses
against absurd headers with no storage. They test host policy, not native UB.

Eight compiled mutants fail assertions (exit 101): suffix on ties, forward
prefix copy, missing suffix copy, stale head, stale length, short returned row,
wrong None niche and clearing unrelated output on miss. The compiler comparator
separately rejects 1,770 individual non-relocation byte changes, twenty redirected
operands, twenty wrong addends and eight short/long extents, bypassing the whole-
image/body hash guards for those controls. These are comparator sensitivity
checks, not execution of corrupted target instructions. Both compiler builds
produce identical four-function records and both test outputs agree.

## Validation and limits

`offline.log` retains original successful replay output. `validation.txt` records
the exact checks, two absolute replay roots and final results. Baseline
`make doctor` and `make verify` passed with logs under `work/worker36/`.
Inventory and literal inputs were not interpreted or changed; `make reproduce`
is not applicable. Full-suite/catalogue runs remain with the coordinator.

No full-function identity is claimed for the safe adapter, and no component or
whole-node gate changes. Original private row types, pointer ownership transfer
into live runtime objects, application key lookup, B-tree removal/demotion,
diagnostics, unwind metadata and integrated unregister remain separate. The
adapter's head store follows its safe copies, whereas native prefix removal
stores head before memmove; intermediate/crash states and overlapping API
arguments are outside the claim. Rust borrows exclude aliased header/output/data.
Next connect this physical compact mutation to a checked ownership-aware state
adapter without interpreting stale pointer-bearing rows as live objects.
