# RE-008: call targets of consensus in node #115, and which have a window

- **Component:** `consensus` (issue #3926). The identity gate stays false.
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The
  binary is read as data and never run.
- **Question:** the identity gate needs the call targets of the component as well as its functions. Which functions do the
  816 counted consensus functions reach by direct call, tail jump or RIP-relative address (`lea`), and which of those have
  no window?
- **Claim status:** observation (edges decoded from the ELF, registry and owner-table lookups). No window, gate or
  denominator changes.

## Method

Adapted from [RE-012-node115-node-runtime-call-target-closure](../RE-012-node115-node-runtime-call-target-closure/README.md)
(same edge rule and the same objdump cross-check; only the counted set and the inventory columns differ).

- The counted set is the consensus `total_function_windows` set: [total.py](../RE-008-node115-consensus-owned-inventory/total.py)
  `count()` over the committed [inventory.tsv](../RE-008-node115-consensus-owned-inventory/inventory.tsv) and
  [candidates.tsv](../RE-008-node115-consensus-owned-inventory/candidates.tsv) of the owned inventory (its seven backed classes
  plus private callees). [calltargets.py](calltargets.py) writes it to [counted.tsv](counted.tsv) (816 rows).
- Edges come from RE-001 `decode.load()` (capstone): direct calls, direct jumps that leave the function, and `lea`
  RIP-relative operands, kept when the destination is an `.eh_frame` function start other than the caller.
- Each distinct target is a row of [targets.tsv](targets.tsv): `counted` (a counted inventory row; its gap is the inventory's gap),
  `registered` (a node115 window of any component and mode starts there; component and dependency tag listed), or
  `unregistered` (no window; the RE-001 `owners.tsv.gz` owner, class and rule are listed, and `inventory_set` gives the
  consensus inventory class when the target is a listed row).
- [verify.py](verify.py) decodes the 816 extents again with GNU objdump (not capstone). It requires the same target set,
  the same caller count per target, each target size equal to its FDE extent, and each counted extent equal to its FDE.
  Negative controls: dropping the only caller of `0x150e1d0` and moving one target by one byte are both detected.

Vtable slots are not edges here; the consensus `Expected` vtables are in
[RE-008-node115-consensus-expected-vtables](../RE-008-node115-consensus-expected-vtables/README.md).

## Result

Run on origin/main `90f415da69` with the windows of RE-008-node115-block-bundle-check and RE-008-node115-timeout-chain-join (all numbers in [offline.log](offline.log),
last block). objdump finds 4,764 call, jump and lea sites with 1,701 distinct targets and no disagreement.

| Class | Targets | Bytes |
| --- | ---: | ---: |
| counted (consensus inventory) | 381 | 255,880 |
| registered, any component or dependency tag | 1,300 | 639,058 |
| unregistered | 20 | 29,998 |
| **distinct targets** | **1,701** | |

Largest registered groups ([summary.json](summary.json), `registered_by_component`): foundation/vendored-crates 489 targets (192,892 B),
foundation 130 targets (142,172 B),
foundation/rust-alloc 208 targets (109,235 B),
foundation/rust-core 220 targets (57,117 B),
transport 27 targets (26,486 B),
consensus/rust-alloc 33 targets (25,551 B).

The 20 unregistered targets (29,998 B; [unregistered.py](unregistered.py) lists them all), by consensus inventory class:

| Inventory class of the target | Targets | Bytes |
| --- | ---: | ---: |
| `library-instance` (not counted) | 7 | 12,742 |
| not in the inventory | 9 | 11,874 |
| `base-instance` (not counted) | 2 | 2,591 |
| `linked-elsewhere` (not counted) | 1 | 2,298 |
| `decided-elsewhere` (not counted) | 1 | 493 |

12 of the 20 are called from a window that is already registered, so their bodies are the next call-target units.
Largest: `0x514ef40` (6,032 B, BTreeMap internals, RE-001 `sysroot:alloc` lead), `0x2cc02d0` (3,659 B, RE-001 lead node-runtime),
`0x57d4af0` (2,700 B, `sysroot:alloc` lead). The previous snapshot (803 functions, 2026-12-24) had 30 (45,591 B).

Inference: the consensus call graph is nearly closed under registration. 1,681 of 1,701 distinct targets (98.8%) are
counted or registered, and every unregistered target is generic or library code, a lead, or a body that no inventory rule
places. These 20 are what the identity gate still needs for call-target closure, besides the counted rows that are not yet
compared (the inventory gap).

## Limits

- `registered` means a window starts there; it does not say the window is relocation-qualified or raw-equal, and it is not
  proof of owner.
- Indirect calls, vtable slots and jump tables are not edges.
- The table follows the committed inventory snapshot; when it changes, rerun `calltargets.py` and `verify.py`.

## Check

```sh
python3 research/work-items/RE-008-node115-consensus-call-target-closure/calltargets.py
python3 research/work-items/RE-008-node115-consensus-call-target-closure/verify.py
python3 research/work-items/RE-008-node115-consensus-call-target-closure/unregistered.py
python3 tools/run_tests.py --only test_consensus_call_target_closure_115.py
```
