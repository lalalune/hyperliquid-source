# RE-009: call targets of abci in node #115, and which are compared

- Component: `abci` (issue #3923). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The
  binary is read as data and never run.
- Question: the identity gate needs the call targets of the component as well as its functions. Which functions do the
  counted abci functions reach by direct call, tail jump or RIP-relative address (lea), and which of those have no window?
- Claim status: observation (edges decoded from the ELF, registry and owners-table lookups). No window, gate or
  denominator changes.

## RE-009 #3923 direct calls from the revised inventory

The [ABCI inventory](../RE-009-node115-abci-function-inventory/inventory.tsv)
at `0f5df707fd2a13eb6b337b48278b24b2b4dea532` has SHA-256
`6413d27886e0dd014334d1eb1f75f120cf676ade8c44aaa9b666efaf5b5e0aa5`.
[current/inventory.tsv](current/inventory.tsv) is a copy of it, and the
table, [verify.py](verify.py) and the test read this copy. Before, they read
the inventory of the day: `5b26cdeaec` and `0f5df707fd` reran it without the
closure, and the test failed although no recorded edge was wrong.

Recomputing sets A, B, C and M gives 2,410 callers. Capstone and GNU
objdump agree on 8,310 edge sites and 2,350 distinct target starts.
The independent check rejected both removed callers and the one-byte
shift. See the [Linux replay](current/offline.log).

The table before this one was decoded from the inventory with SHA-256
`ba2a04efe7b582eed3e69275cc5376e31a256ed42d303b5f35ecd6448954ef18`: 2,392
callers, 8,111 sites and 2,286 targets. Its [targets](inventory-ba2a04ef/targets.tsv),
[summary](inventory-ba2a04ef/summary.json) and [log](inventory-ba2a04ef/offline.log)
are kept as `43896ed90c` recorded them.
Of the [current targets](current/targets.tsv), 2,282 also occur there. There are 68
additions and 4 removals. The [new snapshot](current/summary.json)
counts 673 inventory targets, 1,652 registered targets outside the counted
set and 25 unregistered targets totaling 84,887 bytes. Of these 25,
22 have a caller with a comparison window. The inventory labels 12 as
library, leaves 3 open and omits the other 10. These labels alone do
not establish ownership. The comparison tests recheck all recorded
window extents and ELF digests across the four snapshots, including
the 2,321 targets with a window in this run and the 4 removed targets.
Of those 4, `0x2bc1e40`, `0x3d3fa20` and `0x3d40b30` have a window in all
three older tables and `0x412ad90` only in `inventory-ba2a04ef`. `f239fa9e5f`
had overwritten that table, so the window of `0x412ad90` was not checked
until the table was put back. No new comparison credit or gate change
follows from identifying an edge.

## #17906 replay of the previous inventory

At `2bcb8cb9001e4f5cfea52860f5d14341c9bb8465`, comparing 2,423 callers with
the historical table produced 77 GNU objdump disagreements. The original
2,394 callers still decode to the original table with zero disagreements.
The two input hashes below are SHA-256 of `inventory.tsv`.

| Inventory source | SHA-256 | Callers | Direct call, jump and lea sites | Distinct targets |
| --- | --- | ---: | ---: | ---: |
| Original run at `5c2f6a5e060e13fc61456b93c251302e12211a3d` | `74bdc98be96fa82a97b6859d07072433ed9134eb2c3487835bd62e26ead11294` | 2,394 | 7,203 | 2,096 |
| Inventory at `2bcb8cb900` | `d2e7fc80e9f11fa7840a7629b8cf1eaf951304c9a7898fcfd5bb1c83813b2e02` | 2,423 | 7,661 | 2,190 |

The counted set gained 47 functions and lost 18. All 131 new targets come
from added callers, and all 37 removed targets were reached only from removed
callers. Among the 2,059 common targets, 76 caller counts changed and every
extent stayed fixed. For example, adding `0x141a250` brings in the single
caller of `0x141aa00`. Dropping `0x2754580` removes the only counted caller
of `0x21fe880`.

[Previous targets](inventory-d2e7fc80/targets.tsv), [summary](inventory-d2e7fc80/summary.json) and
[verification](inventory-d2e7fc80/offline.log) are separate from the historical files
below. The previous table has 676 counted, 1,443 registered and 71 unregistered
targets. Of the last group, 63 have a registered caller. The independent
objdump check binds both the inventory and #115 ELF digests. It detects
dropping either single caller at `0x14c3950` or `0x141aa00`, and a one-byte
shift at `0x141a8c0`.

The tests separately check that all 1,901 previously registered addresses
and all 2,108 registered addresses in the previous table still have the
recorded extent and a matching #115 body digest. This includes the three
[EVM writers](../RE-011-node115-i17906-evm-writers/README.md), now counted
in C. Their `counted` classification alone cannot establish registration.
No registry rows or progress gates change.

## Original measurement

Adapted from [RE-012-node115-node-runtime-call-target-closure](../RE-012-node115-node-runtime-call-target-closure/README.md)
(same scripts; only the inventory path, the counted sets and the wording differ). The counted set is the 2,394 functions
of sets A, B, C and M of the [abci function inventory](../RE-009-node115-abci-function-inventory/README.md), the same set
behind `total_function_windows` in research/progress.json. [calltargets.py](calltargets.py) takes their edges from RE-001
`decode.load()` (capstone): direct calls, direct jumps that leave the function, and `lea` RIP-relative operands, kept
when the destination is the start of an `.eh_frame` function other than the caller. Every distinct target is a row of
[targets.tsv](targets.tsv):

- `counted`: the target is itself a counted inventory row (its gap is the gap of the inventory);
- `registered`: a node115 window starts there (any component; component and dependency are listed);
- `unregistered`: no window; the RE-001 `owners.tsv.gz` owner, class and rule are listed.

`compared_callers` counts the callers that have a registered window. Vtable slots are not edges here; they are in the
[vtable census](../RE-009-node115-abci-vtable-census/README.md).

[verify.py](verify.py) decodes the same 2,394 extents again with GNU objdump (not capstone) and requires the same target
set, the same caller count per target and each size equal to its FDE extent. Negative controls: dropping the only caller
of `0x14c3950` and moving one target by one byte are both detected. All numbers below are in [offline.log](offline.log).

## Result

| Class | Targets | Bytes |
| --- | ---: | ---: |
| counted (inventory A/B/C/M) | 676 | 339,026 |
| registered, any component or dependency tag | 1,265 | 825,313 |
| unregistered | 155 | 433,147 |
| **distinct targets** | **2,096** | |

objdump finds 7,203 call, jump and lea sites with these 2,096 targets, and no disagreement. The registered targets by
component and dependency tag are in [summary.json](summary.json) (`registered_by_component`); the largest groups are
foundation with a vendored-crates tag (544 targets, 431,197 B), foundation/rust-alloc (214) and foundation/rust-core (174).

The 155 unregistered targets, by abci inventory row:

| Inventory row | Targets | Bytes | Meaning |
| --- | ---: | ---: | --- |
| library | 99 | 304,111 | inventory row library: library-generic code (owners leads: rmp_serde 93 targets, 199,632 B over all rows) or proved elsewhere |
| open | 16 | 51,510 | inventory row open: owner not proved |
| not listed | 40 | 77,526 | not an abci inventory row: shared helpers or code owned elsewhere |

118 unregistered targets (296,184 B) are called from at least one function that already has a window, so the call fields
of those windows point at code nobody has compared yet. The largest are the three 22,950 B `Exchange` state readers
`0x199ce60`, `0x32caf70` and `0x49da420` (owners table: proved `component:exchange`, inventory row library), then
`0x4de94a0` (4,783 B, hashbrown lead) and rmp_serde instantiations of 3,300 to 4,100 B. The full list is the fourth
command of [offline.log](offline.log).

## Observations for the owners

- The owners table leads 9 unregistered targets (46,449 B) to abci (last command of offline.log), all by rule
  `callers-first-party` or `inventory`, none proved. They include the two `exchange_end_block` candidates `0x54897e0`
  (12,544 B) and `0x5486720` (12,480 B), which are not counted rows: their owner is still open with exchange (#3919).
- The three 22,950 B state readers are proved exchange by own type in the owners table, and abci is only a caller
  (`0x32caf70` from the compact restore `0x3266520`). They belong to the exchange gate.

## Inference

The abci call-target gap is dominated by library-generic serde code that abci instantiates (rmp_serde) and by exchange
state readers. Neither is first-party abci code; closing them helps abci identity through the call fields of abci windows.

## Limits

- Indirect calls (through registers, vtables, the GOT) are not edges. Jumps through a jump table stay inside the
  function and are not targets.
- The class column reads the registry at the time of writing. The test accepts classes that move from unregistered
  to registered; the binary columns (target, size, counted callers, inventory row) must reproduce exactly.
- The default output directory is now `current/`. Before a refresh, copy its `targets.tsv`, `summary.json` and
  `offline.log` to `inventory-<first eight digits of the inventory digest>/` and add that folder to `REPLACED` in the
  test. A window registered since the table before may be recorded nowhere else.
- The current table covers the counted functions of `current/inventory.tsv`. Functions that a later inventory adds are
  missing from it until `calltargets.py` runs again. `cmp` of the copy and the inventory shows whether that is due.

## Reproduce

    P=research/work-items/RE-009-node115-abci-call-target-closure
    python3 $P/calltargets.py --inventory $P/current/inventory.tsv --out work/check
    python3 $P/verify.py

Without arguments `calltargets.py` decodes the inventory as it is now and replaces the table and the copy in `current/`.
Keep the replaced table first (see Limits). The two totals in the test then have to follow.
