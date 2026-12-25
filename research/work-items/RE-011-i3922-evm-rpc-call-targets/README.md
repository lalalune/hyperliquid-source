# RE-011: call targets of the evm-rpc inventory functions in node #115, and their compare state

- Component: `evm-rpc` (issue #3922). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The
  binary is read as data and never run.
- Question: the identity gate needs the call destinations of the component as well as its functions. Which
  functions do the counted evm-rpc functions reach, and does each of them have a registered window?
- Claim status: observation (edges decoded from the ELF; registry and generated catalogue lookups). No window,
  gate or denominator changes.

## Rerun of 2026-12-25 (#3929)

On main `10aff042f7` the inventory counts 194 functions (192 in the previous run). They reach 655 distinct
targets: 97 counted, 547 registered elsewhere or as library code, and **11 without a window**
(60,848 B; 14 with 65,667 B before). capstone and GNU objdump agree on all of them
(edges 2363, targets 655, got slots 134 (imports bcmp,memcpy,memmove), disagreements 0), and the three controls are detected. Referenced data: data.rel.ro destinations 191, covered by a data window 151, gaps 40.
[offline.log](offline.log) and the tables are from this run. The numbers in the sections below are from the earlier run.

## Method

The counted set is every row of the [evm-rpc function inventory](../RE-011-i3922-evm-rpc-function-inventory/README.md)
in sets A, B and C (192 functions, 297,814 B on main `ad09483ebf`). Rows marked `library` or `open` are not counted.
The scripts are those of the
[serialization call-target packet](../RE-005-node115-serialization-call-target-closure/README.md); only the
inventory path, its column names, the set filter and the counted label are changed.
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

- 4,638 call, jump, `lea` and GOT edges (2,139 call, 34 jmp, 201 lea, 2,264 got); 651 distinct targets.
- 96 targets are counted evm-rpc functions (82,053 B). 541 (284,617 B) have a registered window of some
  component. **14 targets (65,667 B) have no window.**
- `.got`: 133 slots at 2,553 sites. 125 slots are `R_X86_64_RELATIVE` to a function start; 3 are
  `R_X86_64_GLOB_DAT` imports from glibc (`bcmp`, `memcpy`, `memmove`); 5 are `R_X86_64_RELATIVE` to data
  (`0x64040c0`, `0x64040e8`, `0x64f06c0`, `0x64ffe90`, `0x6500090`; listed in [got.tsv](got.tsv), not examined here).
- Of the 14 unregistered targets, 5 (30,720 B) are `library` rows and 1 (640 B, 0x16e5ba0, a base
  FileModTimeTracker instance) is an `open` row of the inventory (reached only from evm-rpc, owned by a published
  crate or left to foundation). The other 8 (34,307 B) also have callers outside evm-rpc, so the inventory does not
  list them; the largest is `0x1e26230` (11,373 B, serde_json). The largest library row is `0x2962aa0` (19,117 B, RE-001
  owner lead `evm`, revm handler code). Since `fffb7793dd`, main registered `0x26e6df0` (alloy-request-readers,
  foundation/vendored-crates, which fits the lead below), `0x2f1cec0` (p14 jsonrpsee batch, foundation/vendored-crates)
  and, on 24 Dec, nine former inventory C rows and three library rows with dependency tags (see the inventory README).
- At the catalogue of `ad09483ebf`, two registered targets are not equal outside relocations: `0x298d2f0` and
  `0x298e150` (differs), both `foundation/vendored-crates`; 11 registered targets are not yet in the catalogue
  (`uncompared`, listed in offline.log).

## Function pointers in referenced data (vtables)

[vtables.py](vtables.py), adapted from the serialization packet, takes every RIP-relative operand of the counted
functions that lands in `.data.rel.ro`. When a registered data window covers the destination, every
`R_X86_64_RELATIVE` slot of that object is examined; otherwise the destination is a data-window gap, listed in
[vtable-gaps.tsv](vtable-gaps.tsv), and only the 8-byte slot at the destination itself is examined. A slot whose
addend is a function start is a code pointer ([vtable-targets.tsv](vtable-targets.tsv)).

- 191 distinct `.data.rel.ro` destinations; 72 are covered by a data window, **119 are not** (7 closed by
  [RE-011-i3922-evm-rpc-relro](../RE-011-i3922-evm-rpc-relro/README.md)).
- 175 objects or slots examined: 60 code-pointer slots with 40 distinct targets (18 counted, 22 registered), all
  compared at `ad09483ebf` (19 raw-equal, 21 equal outside relocations); 120 slots point into `.rodata`.
- Limit: for the 119 uncovered destinations the rest of the object is not examined, so code pointers at later
  slots of those vtables are not listed. They become visible as data windows are registered.

## What this means for the gate

Observation: closing the call destinations of evm-rpc needs windows for those 14 targets (or a recorded reason why
each is outside the scope of the component) and real matches for the three not-equal registered targets, plus data windows for the 119 `.data.rel.ro` destinations that have none.
Inference: most of them are dependency code (serde_json, jsonrpsee, std, alloc, http, tokio, keccak-asm) that
should be registered with a `dependency` tag under the component that owns it, not counted as evm-rpc.

Four unregistered targets have no RE-001 owner. [leads.py](leads.py) prints the Locations and strings each one
references (output in [offline.log](offline.log)); the owners below are leads, not proofs:

- `0x26e6df0` (11,831 B; callers `0x1f66f60` eth_getLogs ParamsObject reader and `0x1d6bdb0` StreamDeserializer of
  Filter): the strings `fromBlock`, `toBlock`, `address`, `topics`, `cannot specify both blockHash and
  fromBlock/toBlock` and Locations `alloy-rpc-types-eth/src/filter.rs:1072:21` and serde_json `de.rs`/`read.rs`.
  Lead: the serde_json deserializer of `alloy_rpc_types_eth::Filter` (dependency code).
- `0x1720370` (4,625 B) and `0x171fb30` (2,097 B), reached only through `.got`: Locations in `alloy-rlp/src/encode.rs`
  and `alloy-consensus/src/block/mod.rs` and `block/header.rs` (`0x1720370`); none in `0x171fb30`. Lead: alloy-consensus block or
  header RLP code. Unknown: the concrete type.
- `0x16bffa0` (1,526 B), reached only through `.got`: the string `Response is too big` and no Location. Lead:
  jsonrpsee `MethodResponse` building code, next to the registered evm-rpc helper `0x16bff00`.

## Reproduce

    python3 -B research/work-items/RE-011-i3922-evm-rpc-call-targets/calltargets.py --out "$TMPDIR/ct"
    python3 -B research/work-items/RE-011-i3922-evm-rpc-call-targets/verify.py
    python3 -B research/work-items/RE-011-i3922-evm-rpc-call-targets/vtables.py --out "$TMPDIR/ct"
    python3 tools/run_tests.py --only tests/test_evm_rpc_call_target_closure_115.py
