# RE-004 (#3908): genesis of a deployed spot token, longer state layout (0x55c2db0)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.

| #115 extent | bytes | raw-equal | in relocation fields | other differences | earlier candidates |
| --- | --- | --- | --- | --- | --- |
| 0x55c2db0..0x55c3676 | 2246 | 2133 | 140 | 0 | 2243 B (registered), 2236 B (`genesis_b`) |

Replaces the extent-mismatch candidate of `RE-004-node115-spot-deploy-genesis-55c2510` under the same window id. Raw-equal counts
include bytes of relocation fields that happen to be equal. The body is unlinked: relocation fields are masked in the comparison,
and their destinations are read from #115 (one address per symbol). 7 constants behind relocations are compared as well: the
256-entry power table, the integer-to-double pairs and the panic Locations (line, column, file name) `spot_meta.rs:119:33`,
`:590:25` and `books.rs:19:47`. The unwind program and the exception table are not compared here.

## Observed

The function has the steps of its twin 0x55c2510 (packet `RE-004-node115-spot-deploy-genesis`): parse the maximal supply, genesis on
the ledger (0x3bf5120), one event per balance, a default row per user, then the price in the book rows of the pairs quoted in token 0.
Differences to the twin: log at state +0x7c0 with the recorder 0x51fb310 (not 0x3fbb2a0), rows at +0x14d8, chain byte at +0x170a,
last argument of the ledger callee at +0x18f8, books at +0x4648.

## What closed the difference

The source is the `genesis_b` form of the twin's packet. Two things differ:

1. The type of the event has a part whose drop code passes on the address of the event (here a B-tree map in another variant). With only
   strings in it, LLVM proves that dropping the event does not keep its address, joins the event with the copy that is passed to the
   recorder and drops the lifetime markers. The event then keeps a stack slot of its own (frame 0x20 larger). In the node it
   shares its slot with the result of the ledger callee.
2. The recorder stands beside its caller, so the caller knows that it only reads the event, and the copy for the argument goes away.

Which variant of the event has that part is not known: a B-tree map, a map of the state or a type with a drop function of its own
gave the same bytes. The names are descriptive, not observed.

Build devices, no claim about the node: four codegen units for `l1` (3 and 6 also gave these bytes, 1, 2 and 16 did not), `books` as a
crate of its own, the extra users of the row table in `rows.rs`, callees with stand-in bodies that may unwind.

## Reproduce

```sh
python3 -B research/work-items/RE-004-node115-spot-deploy-genesis-55c2db0/verify.py --rebuild --self-test
python3 -B tools/run_tests.py --only tests/test_spot_deploy_genesis_55c2db0_115.py
```

`offline.log` is the recorded run. No gate changes.
