# RE-010 #3919: exchange state readers and drops, node #115

- Components: exchange, assets, orderbook, risk, plus foundation (sysroot and published crates). The component of each
  extent is in [census.json](census.json). The `UserStates` visitor 0x2fc7210 moved from exchange to risk on 2026-12-23
  (exchange lead review): its only caller is the risk window serde-family-b-32daf90, and every other registered
  `UserStates` field visitor, `expecting` text and serializer is risk. Bytes and bodies are unchanged.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Addresses are static ELF VAs with exclusive ends. No gate change is requested.

## Result

42 complete unwind extents, 144,512 bytes, equal to compiler output of the authored harness outside relocation fields
(133,031 bytes also raw-equal). 21 distinct bodies. The largest are:

| Record | Function | Extents | Bytes each |
|---|---|---|---:|
| SpotMeta | MessagePack reader | 0x1c14a50, 0x48b9160 | 20,869 |
| SpotMeta | JSON reader | 0x1e54850 | 18,247 |
| ActionDelayer | JSON reader | 0x1f42c60 | 9,548 |
| Level | JSON reader | 0x1eb84c0, 0x1f21030 | 6,281 |
| SpotMeta | byte sequence visitor | 0x18040a0, 0x47db550 / 0x2f88890 | 4,444 / 4,604 |
| TwapState | JSON reader | 0x1e99430, 0x1ec88f0 / 0x3fe0c40, 0x40e2460 | 4,390 / 4,469 |
| UserStates | byte sequence visitor | 0x2fc7210 | 2,539 |

The rest are the drops of SpotMeta, OutcomeTracker, UserStates, FundingTracker and ActionDelayer, two sorted-tree
builders and one small sequence visitor.

## Harness

[harness/](harness/) is a copy of the MIT [order harness](../RE-008-fam-a-order-decoders/state/) with authored changes:

- `chrono::NaiveDateTime` 0.4.38 replaces the 12-byte date stand-in, and `Reserves` has the field order `u`, `p`, `t`.
- In `TwapState` the reader's `t` is a plain counter and `n` is the timestamp.
- `Duration::new` tests `is_finite() && >= 0`.
- Every map and set type gets a second by-value consumer (`WalkIt`, features `walk`, `walk-lo`, `walk-hi`). The node's
  state transitions consume these maps; here the consumer only gives the drop of each map a second user, which decides
  whether rustc inlines `BTreeMap::drop`. `plain` leaves out the per-module consumer lists.

These consumers, the feature sets and the codegen-unit counts are build devices. They are not claims about the node's
crate graph. Field names come from the target's own field tables. Field types are inferred from the readers and drops.

[build.sh](build.sh) builds four configurations with Rust 1.95.0, ThinLTO, overflow checks, v0 symbols and a no-op
linker. The compared bodies are the post-ThinLTO object functions. Nothing captured or built is executed. One
configuration does not reproduce all extents, so the comparison is a union over four builds.

| Name | Features beyond book, exchange, sizes | Codegen units |
|---|---|---:|
| lo10 | rmp, json, walk-lo | 10 |
| hi16 | rmp, json, second, walk-hi | 16 |
| rh3p | rmp, walk-hi, plain | 3 |
| rj6p | rmp, json, walk-lo, plain | 6 |

## Comparison

[replay.py](replay.py) uses the shared [census checker](../RE-008-alt-state-decoders/census.py): equal extent length,
equal bytes outside four-byte relocation fields, and an operand check for every field (jump tables arm by arm, constants
by value, function references at function starts, relocated data in relocated sections). First-party credit also needs the
record's own field or type names in the operands. Five equal bodies failed the operand or name check and are not
registered. `elsewhere` in [plan.json](plan.json) lists starts that other workers were rebuilding at the time; they are
left out here even where this harness reproduces them.

Controls: changing one unmasked byte of each saved body must fail the comparison (checked for every extent), and the
unmodified order harness reproduces none of the 42 (see [offline.log](offline.log)). A second build of all four
configurations reproduces every body.

## Reproduce

From the repository root, with Python 3, pyelftools and binutils:

```sh
p=research/work-items/RE-010-i3919-exchange-state-readers
bash $p/build.sh work/states/a
d=x86_64-unknown-linux-gnu/release/deps
python3 -B $p/replay.py --verify work/states/a-{lo10,hi16,rh3p,rj6p}/$d
python3 tools/run_tests.py --only tests/test_exchange_state_readers_115.py
```

## Limits

- Callees and data are compared per extent. A referenced callee is only checked to be a function start, so equality of one
  extent says nothing about its callees.
- `ActionDelayer` uses a stand-in for the 226-variant action enum (240 bytes, out-of-line reader and drop). Its extents
  are compared; that type is not established.
- `BolePool`, the `uaR` items and the `ust`, `uac` and `vlt` values of `Locus` are still stand-ins in the harness. No extent
  registered here reads them.
- Unwind records and exception tables are not compared here.
- The readers of the enclosing `Exchange` (0x199ce60, 22,950 bytes) and `Locus` (0x1ac8460, 23,802 bytes) are still unequal.
  Next: give `Locus.uaR` and `Locus.vlt` their real element types.
