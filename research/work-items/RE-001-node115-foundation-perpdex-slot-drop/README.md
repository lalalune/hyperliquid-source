# RE-001: drop glue of the boxed PerpDex slot enum (0x2ca0070, 0x563b980)

- Component: foundation (drop glue, dependency rust-core), issue #3906. Target: Linux x86-64 node #115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- 2 complete functions, 856 bytes (701 raw-equal), match outside the compiler relocation fields: the whole .text FDE
  has the same length and the same bytes elsewhere (RE-012-node115-state-encoders engine, five altered copies rejected).
  Both windows are newly registered (shard research/byte-windows/foundation-perpdex-slot-drop.json).
- The types are layout stand-ins. Static analysis and compilation only; the captured binary is never run.

## Observations (offline.log)

- 0x2ca0070 and 0x563b980 have the same shape (428 bytes). rdi is a tag and rsi a box: tag 0 drops the box,
  any other tag returns. The box holds 0x710 bytes and is freed with sdallocx(ptr, 0x710, 0).
- Inside the box: a Vec of 0x120-byte elements at +0 (element drop called in a loop that continues on unwind),
  a field at +0x18 dropped by 0x2c99040, one at +0x188 dropped by 0x2c85d40, a deque-or-map at +0x1e0
  (capacity niche i64::MIN selects a BTreeMap at +0x1e8, otherwise VecDeque::drop then a free of cap*0x78),
  and a 0x510-byte field at +0x200 dropped by 0x2c9f7f0.
- The callees at the target addresses are already registered as drop_in_place<book::Book<M>> (0x2315540),
  drop_in_place<trackers::FundingTracker> (0x2c99040), drop_in_place::<S469> (0x2c85d40),
  BTreeMap<exch::Perp, exch::Annotation>::drop (0x2477d80), VecDeque<(exch::Perp, exch::Annotation)>::drop
  (0x24f9a60), drop_in_place<L1Map<..>> (0x2c83960, used on the unwind path, same size as ours: 102) and
  drop_in_place::<S881> (0x2c9f7f0). The first 0x200 bytes are therefore the PerpDex of
  RE-008-alt-top-state-trackers (books, funding_tracker, twap_tracker, perp_to_annotation), in that order.
- 0x2ca0070 has one direct caller, 0x2c45ebc, in a landing pad of 0x2c44c50. 0x563b980 has two, 0x55a8609 and 0x55a9b49.

## Inferences and limits

- The two-word enum, the 0x710-byte record and the 0x510-byte field are not named here. Slot, DexState and
  Record881 in harness/src/main.rs are names chosen for this packet. The element and field types are stand-ins
  of the right size whose out-of-line Drop may unwind, so each target call site is one call; their compiled
  sizes differ from the target callees (offline.log lists both). This is a layout reconstruction, not the node source.
- The by-value (tag, box) form comes from ArgPromotion of drop_in_place::<Slot>. rustc 1.95.0 emits it when the
  slot is dropped only on an unwind path and the box has no other drop site, so drop_in_place::<Box<DexState>>
  inlines into the slot drop. user()/take() in the harness are stand-in callers that create that situation;
  nothing is claimed for them.
- The callers 0x2c44c50 and the 0x55a8xxx functions are not registered and their owner is not established here.
- Unwind tables are not compared. No gate changes.

## Reproduce

    python3 -B rebuild.py               replay bodies.bin against the target and reject five altered copies
    python3 -B rebuild.py --callees     also list each callee: compiled size, target address, target size, window
    python3 -B rebuild.py --build DIR   compile harness/ (cargo +1.95.0, codegen-units 16, vendored crates only) and
                                        check that the build reproduces records.json and bodies.bin
    python3 callers.py 2ca0070 563b980  direct call sites in the target

offline.log is the output of these commands.
