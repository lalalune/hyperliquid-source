# RE-001 · JSON reader of the pending agent removals set, 0x1e3c060 (partial, #11389)

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This packet narrows 0x1e3c060..0x1e3c722 (1,730 B). It does not match it, and it registers no window.

## Observations (#115, checked by `compare.py` and the test)

* 0x1e3c060 is `<&mut serde_json::Deserializer<_> as Deserializer>::deserialize_seq` with the visitor of
  `BTreeSet<(Address, Time)>`. It calls `BTreeMap<(Address, Time), SetValZST>::insert` 0x243d6e0, which
  RE-008-alt-pair-contexts registered under that name. 0x1e3c41c is the only direct call of 0x243d6e0 in 0x1d00000..0x5800000 (offline.log).
* Each element is a two-element tuple read inline: the Address through `deserialize_str` 0x1e3e180 and the Time
  through 0x1e3e040, then `end_seq` 0x1d77cf0. The other callees are `has_next_element` 0x1dbe700, the BTreeMap drop
  0x246fa80 and `Error::fix_position` 0x2cf8390.
* Its only direct caller in 0x1d00000..0x5800000 is 0x1dd1300 in the `next_element_seed` 0x1dd1000, a JSON `(User, value)` row seed already
  registered by RE-001-node115-foundation-json-harness-neighbours, where it was built from another value type
  (1,050 of 1,160 bytes raw-equal).

## Inference

The value type of that row is `BTreeSet<(Address, Time)>`, i.e. the JSON form of
`AgentTracker.user_to_pending_agent_removals: SeqMap<User, BTreeSet<(Address, Time)>>`, the type that
RE-001-node115-p05-state-drops found from the drop glue. The RE-001-node115-state-json-readers harness still declares
`SeqMap<User, (Address, Time)>` there. `build.sh` copies that harness, changes only this field and builds it with
the same settings (rustc 1.95.0, release, ThinLTO, serde 1.0.229, serde_json 1.0.154, jemalloc).

## Result (compare.json, offline.log)

The build has one such reader: 1,704 B and 370 instructions, against 1,730 B and 374 in #115. After immediates,
displacements and branch/call targets are normalised, the similarity ratio is 0.991935 and the instruction streams
differ in three hunks at one place. Before the tuple's `end_seq` call, #115 copies the 32-byte
`(Address, Time)` value from its result slot into a second stack slot, and copies it again after the call. The build
makes one copy, after the call. All differing instructions are `movups`/`movaps` moves.

## Unknowns

* Which source or build difference makes #115 keep the value in a separate slot across `end_seq`. In an exploratory
  build that is not part of this packet, serde_json 1.0.152 in place of 1.0.154 gave the same hunk. The `Time`
  stand-in carries the NonZero niche of chrono 0.4.38 `NaiveDate`.
* The census matcher of RE-008-alt-state-decoders found no other unregistered function of this build equal to #115
  outside relocations. That run is not part of this packet.

## Reproduce

```
bash research/work-items/RE-001-node115-p05-pending-removals-json/build.sh OUT1
bash research/work-items/RE-001-node115-p05-pending-removals-json/build.sh OUT2
python3 research/work-items/RE-001-node115-p05-pending-removals-json/compare.py OUT1 OUT2
python3 research/work-items/RE-001-node115-p05-pending-removals-json/compare.py
python3 tools/run_tests.py --only tests/test_node115_p05_pending_removals_json.py
```
