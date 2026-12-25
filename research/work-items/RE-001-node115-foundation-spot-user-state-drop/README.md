# RE-001: drop_in_place::<Option<SpotUserState>> (0x2ac5760)

- Component: foundation (drop glue, dependency rust-core), issue #3906. Target: Linux x86-64 node #115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- 1 complete function, 282 bytes (254 raw-equal), matches outside the compiler relocation fields: the whole .text FDE
  has the same length and the same bytes elsewhere (RE-012-node115-state-encoders engine, five altered copies rejected).
  Newly registered (shard research/byte-windows/foundation-spot-user-state-drop.json).
- The row types are layout stand-ins. Static analysis and compilation only; the captured binary is never run.

## Observations (offline.log)

- None is the value 0x8000000000000001 in the first word. Otherwise the first L1Map (+0) is dropped inline: the
  i64::MIN niche selects a BTreeMap whose IntoIter is drained by a loop of calls to dying_next (0x2441210), else the
  deque buffer is freed with size cap*32. The second L1Map (+0x20) tail-calls BTreeMap drop 0x2470e10 or frees
  cap*24. If dying_next unwinds, the landing pad drops the second map through 0x2ab9b50.
- The four sized callees have the same size in the rebuild as at the target address: dying_next 938, BTreeMap drop
  849, L1Map drop 43 (registered foundation window), panic_in_cleanup 20.
- The six direct callers (0x2b4c118, 0x2b4c15f, 0x2b58798, 0x2b587e0, 0x2b63500, 0x2b6355d) lie in the
  SeqMap<User, V> duplicate-key visitors 0x2b4bdc0, 0x2b58580 and 0x2b631d0; earlier runs (notes, RUN 13) tie V to
  SpotUserState of RE-008-alt-top-state-trackers book.rs: b: L1Map<Token, UserBalance>, D: DailyScaledVlms, S.

## Inferences and limits

- The row types (u64 keys, [u64; 3] and [u64; 2] values) only fix the row sizes 32 and 24 and that rows need no drop.
  The S field is plain words here. This is a layout reconstruction, not the node source.
- The inlining depends on the users of the helpers in the codegen unit. The stand-in users in harness/src/main.rs
  give: several callers of the Option drop, no other drop of SpotUserState (so it inlines into the Option drop),
  other drops of the D map and of its BTreeMap (so they stay out of line), and by-value iteration of the b BTreeMap
  (so dying_next stays out of line). Nothing is claimed for those users.
- Unwind tables are not compared. No gate changes.

## Reproduce

    python3 -B rebuild.py               replay bodies.bin against the target and reject five altered copies
    python3 -B rebuild.py --callees     also list each callee: compiled size, target address, target size, window
    python3 -B rebuild.py --build DIR   compile harness/ (cargo +1.95.0, codegen-units 16, vendored crates only) and
                                        check that the build reproduces records.json and bodies.bin
    python3 callers.py 2ac5760 2ab9b50  direct call sites in the target

offline.log is the output of these commands.
