# RE-001 · drop glue of the 0x168-byte agent tracker, three copies (#11390)

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the
captured binary is read, never executed. Every number below is in [offline.log](offline.log) or [census.json](census.json).

## Question

`0x3029af0`, `0x3d0d280` and `0x3f3c7e0` (1,275 bytes each, one shape) had no comparison. The first is called from
the AgentTracker MessagePack reader (`0x315a860`, calls at `0x315ca54` and `0x315d89d`) and from the HyperEvm-owner
drop `0x3007980`. The state-type harness of RE-001-node115-bole-pool-drops emits `drop_in_place::<AgentTracker>`
with 1,194 bytes: equal up to the fifth `SeqMap` (+0x120), where #115 walks 0x38-byte buckets and calls
`0x392ffe0` (already registered as `drop_in_place::<BTreeMap<32-byte key, SetValZST>>`, 0x170-byte leaves) on
bucket+8, while the harness frees 64-byte buckets with no element drop.

## Method

- `harness/` is the bole-pool-drops harness with one change, in `harness/l/src/trackers.rs`: the fifth field
  `user_to_pending_agent_removals` is `SeqMap<User, BTreeSet<(Address, Time)>>` instead of
  `SeqMap<User, (Address, Time)>`. `(Address, Time)` is 32 bytes, align 8, the layout the target leaf size implies.
- `replay.py` is that packet replay script (comparison, operand checks and registration of
  RE-008-alt-state-decoders/census.py). `plan.json` lists the 66 functions of part list rust-core-p05 that were
  still uncompared on main `ca7a36d91a`; only those can be selected.

## Observations

| Function | Bytes | Raw-equal | Symbol |
|---|---:|---:|---|
| 0x3029af0 | 1,275 | 1,107 | `drop_in_place::<AgentTracker>` |
| 0x3d0d280 | 1,275 | 1,107 | `drop_in_place::<AgentTracker>` |
| 0x3f3c7e0 | 1,275 | 1,105 | `drop_in_place::<AgentTracker>` |

- Two clean builds (BUILD/b2 for `--write`, BUILD/b3 for `--verify --rebuild`): every byte outside the relocation
  fields is equal for all three, 3,825 bytes. The raw-equal column is what the unlinked object shares with the
  target. Relocation fields are not filled; the census checks that each call lands on a #115 function start and
  each GOT slot on a function.
- Negative control: the unchanged harness (BUILD/b1) gives a 1,194-byte drop and selects none of the 66 targets.

## Inference and limits

- The fifth field of the #115 agent tracker holds a set of 32-byte, 8-aligned keys per user. That it is
  `BTreeSet<(Address, Time)>` (pending agent removals keyed by agent and time) is an inference from the layout and
  the field name of the recovered type; drop glue does not see the key field order or types. The other four
  fields are tested only through their bucket sizes and element drops.
- Compiler-generated drop glue: tagged `foundation` with dependency `rust-core`, not first-party credit. No gate
  changes.

## Reproduce

    p=research/work-items/RE-001-node115-p05-state-drops
    python3 $p/replay.py --build BUILD
    python3 $p/replay.py --verify --rebuild BUILD
    python3 tools/run_tests.py --only test_node115_p05_state_drops.py
