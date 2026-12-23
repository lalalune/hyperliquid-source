# RE-009: call targets of abci in node #115, and which are compared

- Component: `abci` (issue #3923). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The
  binary is read as data and never run.
- Question: the identity gate needs the call targets of the component as well as its functions. Which functions do the
  counted abci functions reach by direct call, tail jump or RIP-relative address (lea), and which of those have no window?
- Claim status: observation (edges decoded from the ELF, registry and owners-table lookups). No window, gate or
  denominator changes.

## Method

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
- When the abci inventory is refreshed, rerun `calltargets.py` and rebind the MANIFEST of this packet.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-call-target-closure/calltargets.py
    python3 research/work-items/RE-009-node115-abci-call-target-closure/verify.py
