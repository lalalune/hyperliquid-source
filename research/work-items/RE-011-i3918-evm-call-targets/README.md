# RE-011: call targets of the 646 counted evm inventory functions in node #115, and their compare state

- Component: `evm` (issue #3918). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The
  binary is read as data and never run.
- Question: the identity gate needs the call destinations of the component as well as its functions. Which
  functions do the counted evm functions reach, and does each of them have a registered window?
- Claim status: observation (edges decoded from the ELF; registry and generated catalogue lookups). No window,
  gate or denominator changes.

## Rerun of 2026-12-25 (#3929)

On main `e5338508fc` the inventory counts 648 functions (646 in the previous run). They reach 2,257 distinct
targets: 333 counted, 1,905 registered elsewhere or as library code, and **19 without a window**
(112,097 B; 19 with 96,354 B before). capstone and GNU objdump agree on all of them
(edges 5813, targets 2257, got slots 215 (imports bcmp,memcmp,memcpy,memmove,memset), disagreements 0), and the three controls are detected. Referenced data: data.rel.ro destinations 356, covered by a data window 214, gaps 142.
[offline.log](offline.log) and the tables are from this run. The numbers in the sections below are from the earlier run.

## Second rerun of 2026-12-25 (#17906)

On `8a734141a4` the decoded edges are the same (2,257 targets, 5,813 edges, 0 disagreements). Two more targets have a
window, so **17 have none** (109,447 B). More `.data.rel.ro` data windows are registered: 250 of 356 destinations are
covered (106 gaps), and 289 objects give 60 code-pointer slots with 58 distinct targets (25 counted, 33 registered), all
compared. [offline.log](offline.log) and the tables are from this run. The test accepts further data windows: gaps may
only close, and every slot listed here must still reproduce.

## Method

The counted set is every row of the [evm function inventory](../RE-011-i3918-evm-function-inventory-115/README.md)
in sets A, B, C, M and V (646 functions, 1,149,933 B, the rows behind total_function_windows). Rows marked
`library` or `open` are not counted. The scripts are those of the
[evm-rpc call-target packet](../RE-011-i3922-evm-rpc-call-targets/README.md) (themselves from the
[serialization call-target packet](../RE-005-node115-serialization-call-target-closure/README.md)); only the
inventory path, the set filter, the counted label and the lead addresses in `leads.py` are changed.
[calltargets.py](calltargets.py) decodes the counted extents with RE-001 `decode.load()` (capstone) and records an
edge for a direct call, a direct jump that leaves the function, a RIP-relative `lea` of a function start, and a
`.got` slot whose `R_X86_64_RELATIVE` addend is a function start. Each distinct target is a row of
[targets.tsv](targets.tsv): `counted`, `registered` (a node115 window starts there; component and dependency given)
or `unregistered` (with its RE-001 owners row). `compare_state` is read from the generated
`research/catalogue/byte-coverage.json` and changes as main changes; the test checks only the stable columns.
Every GOT use is a row of [got.tsv](got.tsv).

[verify.py](verify.py) decodes the same extents again with GNU objdump and resolves `.got` with `readelf -r`. It
requires the same targets, caller counts, sizes, GOT uses and slot relocations. Three negative controls (drop the
only caller of a target, move a target by one byte, drop one GOT slot) are each detected. Every number below is in
[offline.log](offline.log); [report.py](report.py) prints its summary sections from summary.json and the inventory.

## Result

- 12,785 call, jump, `lea` and GOT edge sites (8,402 call, 35 jmp, 849 lea, 3,499 got); 2,285 distinct targets.
- 335 targets are counted evm functions (556,961 B). 1,931 (935,117 B) have a registered window of some
  component; 1,237 of them (615,514 B) are `foundation/vendored-crates`. **19 targets (96,354 B) have no window.**
- `.got`: 214 slots at 4,256 sites; 204 slots are `R_X86_64_RELATIVE` to a function start. Imports used:
  `bcmp`, `memcmp`, `memcpy`, `memmove`, `memset`.
- Compare state at the catalogue of this checkout: 883 raw-equal, 1,364 equal outside relocations, 2 differ
  (`0x298d2f0`, `0x298e150`, both `foundation/vendored-crates`), 36 uncompared (the 19 unregistered targets
  and registered windows not yet in the catalogue, among them `0x4210fa0`, action-dispatch).
- The 19 unregistered targets, by inventory row: 2 `library` (`0x54647c0` 18,099 B revm handler,
  `0x44ef480` 6,994 B serde_json), 1 `open` (`0x3ef3d40` 2,145 B, std), 16 not in the inventory (69,116 B,
  they have callers outside evm). The two largest are the revm transact loops `0x433e7a0` (22,684 B, reached
  through GOT slot `0x64e6e38` from the block builders `0x29a6b90` and `0x4344040`) and `0x4345480` (22,298 B);
  ownership pass 5d placed `0x433e7a0` as revm-handler dependency code.

## Function pointers in referenced data (vtables)

[vtables.py](vtables.py) takes every RIP-relative operand of the counted functions that lands in `.data.rel.ro`.
When a registered data window covers the destination, every `R_X86_64_RELATIVE` slot of that object is examined;
otherwise the destination is a data-window gap ([vtable-gaps.tsv](vtable-gaps.tsv)) and only the 8-byte slot at the
destination itself is examined. A slot whose addend is a function start is a code pointer
([vtable-targets.tsv](vtable-targets.tsv)).

- 356 distinct `.data.rel.ro` destinations; 198 are covered by a data window, **158 are not**.
- 286 objects or slots examined: 49 code-pointer slots with 47 distinct targets (25 counted, 22 registered), all
  compared (37 raw-equal, 10 equal outside relocations); 259 slots point into `.rodata`.
- Limit: for the 158 uncovered destinations the rest of the object is not examined.

## Leads for the unregistered targets without an RE-001 owner

[leads.py](leads.py) prints the strings and Locations each one references (output in [offline.log](offline.log)).
Callers come from the inventory packet `callers.py` and from [got.tsv](got.tsv). Leads, not proofs:

- `0x432adb0` (1,178 B): the alloy Header field names (`parentHash` ... `slotNumber`). This is the alloy Header
  writer named in RE-001 ownership pass 2, whose dcopy helpers went to foundation/vendored-crates; lead the same.
- `0x38f74f0` (4,108 B): no string or Location. Callers include `0x3913e20`, registered as `Vec<T>::push` for a
  296-byte T whose drop glue is `0x38f74f0`, the DelayedAction visitors `0x38a35f0`, `0x38a75c0`, `0x38aeb70`
  and the CoreWriter parser `0x38bf120`. Lead: drop glue of the CoreWriter DelayedAction (owner = owner of that type).
- `0x3fbb420` (620 B, GOT slot `0x64e6e70`) and `0x42100c0` (1,504 B, slot `0x64e6e48`, RE-001 lead evm): reached
  only through `.got` from the block builder `0x29a6b90`; no direct caller. `0x3bee3a0` (237 B, slot
  `0x64e7eb0`) is reached only from `0x55ffc90` and `0x5600b00`. No Location in any of the three.

## What this means for the gate

Observation: closing the call destinations of evm needs windows for the 19 unregistered targets (or a recorded
reason why each is outside the component), real matches for the two differing `foundation/vendored-crates`
targets, and data windows for the 158 uncovered `.data.rel.ro` destinations. Inference: most of the reached code
is dependency code (serde, serde_json, rmp-serde, alloy, revm, std, alloc) that is registered with a dependency tag,
not evm first-party credit.

## Reproduce

    python3 -B research/work-items/RE-011-i3918-evm-call-targets/calltargets.py --out "$TMPDIR/ct"
    python3 -B research/work-items/RE-011-i3918-evm-call-targets/verify.py
    python3 -B research/work-items/RE-011-i3918-evm-call-targets/vtables.py --out "$TMPDIR/ct"
    python3 tools/run_tests.py --only tests/test_evm_call_targets_115.py
