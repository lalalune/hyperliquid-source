# RE-012 · Issue 3927 · node_slow_abci_engine runner constructor 0x5649680 (partial: 1896 of 1899 bytes, no window)

- **Target:** node 115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301, FDE 0x5649680..0x5649deb (1,899 B)
- **Owner:** transport. The function inlines the profiled lock constructor whose LockId call carries the Location
  net_utils/src/rw_lock.rs:110:14 (0x64ab898). Its only caller is the slot call at 0x5a6c619 (GOT 0x64ebc98) in
  0x5a6bfb0, which passes the name node_slow_abci_engine (RE-008-slow-abci-engine-115).
- **Toolchain:** rustc 1.95.0, release, thin LTO, overflow checks on, **codegen-units 8**, tikv-jemallocator,
  CARGO_INCREMENTAL=0. Objects are compared before linking (pl02.rebuild, as in the wave34 packet).
- **Status:** partial. The model is 1,896 bytes against 1,899. No byte window is registered, because the lengths differ.

## Result (compare.py, offline.log)

| measure | value |
| --- | ---: |
| target / model bytes | 1,899 / 1,896 |
| target / model instructions | 340 / 337 |
| instructions in equal runs (text without displacements) | 253 |
| relocation fields | 53 (5 have no aligned node instruction) |
| fields whose node referent equals the binding | 46 |
| fields that disagree | 2 (offsets 1752, 1839: cleanup-tail instructions the alignment pairs with neighbours) |
| unwind program / exception table equal | no / no |

Every callee and data reference that the node function uses appears in the model at the matching place:
build_worker_pool 0x1563a60, the two BTreeMap inserts 0x51d4530 / 0x51d4df0, the two L1Map::from_iter instances
0x4d56560 / 0x4d54eb0, the two clone_subtree instances 0x521f010 / 0x521cde0, the two VecDeque clones
0x5841410 / 0x5852ff0, LockId::new 0x154c700 and its drop 0x15516f0, the profile constructor 0x47721f0 (twice),
the enable byte 0x64fdc1c, the key string 0x92a82b, the thresholds 0.05 (0x459038) and 0.35 (0x458f50), and the
drops 0x5620af0, 0x52421a0, 0x5624390, 0x5643d10, 0x56419c0, 0x56385a0.

## Model (harness/)

- runner.rs: Runner::new(engine, name) builds the pool (3, 16, "SlowAbciThreadPool::new"), moves the engine into a
  local, binds Some(limits(0.05)) and Some(limits(Secs(0.35))), and builds Runner { lock, pool, budget }.
- slow.rs: Lock::with_thresholds(value, name, primary, secondary): RwLock::new(value); name.to_owned();
  PROFILING.load(Relaxed); LockId::new(name.to_owned()); profile(name, true, primary.clone(), secondary.clone());
  profile(name, false, primary, secondary). The repr(C) layouts reproduce the node's store offsets: name +0x10,
  Option<Tracking> niche dword 1e9 at +0x128, LockId +0x130, profiles +0x158 / +0x400, RwLock +0x6a8, four
  qwords 0 / 60000 / 525600 / 0 at +0xb20 and +0xb50, the enable byte +0xb40, the pool +0xb48.
- boundary/: the GOT-reached functions and the static (bodies not compared), and L1Map (Large declared before Small).

Inferences, not observations: the names Runner, Budget, Secs, Profile and LockId; the second threshold value type
(node 115 has two instances of every map helper, so the model uses two layout-equal types); the meaning of the
bool passed to the profile constructor.

## Build devices (not claims about the node)

- **Codegen units.** The node's insert (535 B) has VacantEntry::insert_entry inlined, so it stays out of line. In the
  harness the two land in different units unless the unit count is 8 and the slow module's unit is large. The
  simulator (RE-012-node115-tcp-write-polls/cgusim.py, diagnostic build only) predicted this partition, and
  rustc's own partition agreed item for item (600/600). slow::company is a large non-generic function that only
  keeps that unit large.
- other_inserts and other_drops give the inserts and the threshold drops second users.

## What still differs

- The Option<L1Map> clones: the node tests the Large niche (x == i64::MIN, neg/jo) before None (MIN+1); the model
  tests None first. The fast twin 0x567bd50 shows the same Large-first order, so the cause lies in the clone
  source or the type, not in this caller. Tried without effect: Small-first variant order, as_ref().cloned(),
  and no inline(always) on with_thresholds.
- Register choice and stack frame (0xf88 against 0xf28), and the order of the three final memcpys.

## Reproduce

    python3 compare.py                       (replay model.json against the node)
    CARGO_INCREMENTAL=0 PROFILED_TARGET=<fresh dir> python3 compare.py --rebuild
    python3 -m unittest tests.test_slow_abci_runner_ctor_115

The tools read the ELF only; no captured binary runs.
