# RE-007 node #115: set the time of every user record named by a consumed user set, 0x447ebf0

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component risk (issue 3916). Partial packet: one function. It changes no gate.
Crate: `src/node115-risk-user-time-touch`, rustc 1.95.0, 4 codegen units, indexmap 2.10.0 / hashbrown 0.15.4 / equivalent 1.0.2 from the vendored copies in src/node115-risk-spot-hold-release/vendor.

## Result

1 complete FDE, 500 bytes (0x447ebf0..0x447ede4): 468/468 bytes outside the 8 relocation fields (32 bytes) are equal, 0 differences, 3/3 negative controls rejected, and two rebuilds give the same object (offline.log).
The relocation fields are masked, not linked: the compiled object leaves them unresolved. offline.log lists each field and the destination #115 uses there; none of those callee bodies is part of this packet.

**Observed in #115.** Arguments: rdi = owner, rsi = a BTreeSet of 20-byte keys moved in by value (root, height, length), rdx = pointer to a 12-byte value. The body turns the set into an IntoIter and loops on dying_next 0x39094e0. For each key it hashes with 0x4717440 (RandomState keys at owner +0x98/+0xa0), probes the index table at owner +0x78 with RawTable::find 0x3ee6740 over the entries slice at owner +0x68/+0x70, builds an indexmap Entry (occupied or vacant) and calls Entry::or_default 0x4717ed0, then stores the 12 bytes (8 + 4) at +0x68 of the returned record. After the loop and in the unwind cleanup it drains the rest of the iterator with dying_next. Records are 0x74 bytes in 0x98-byte buckets; or_default builds the default record with 1970-01-01 00:00:00 (chrono NaiveDateTime layout) at +0x68. The only callers are three call [rip] sites through the GOT slot 0x64e7a00 (0x2bf6c92, 0x54d3ad2, 0x54d9797), in functions the RE-001 owner table gives to dex-registry; at 0x2bf6c92 the owner is an element of a Vec at +0x7c8 of the caller's state, bounds-checked against +0x7d0 (callers.py and the objdump excerpt in offline.log).

**Inferred.** The 12-byte value is most likely a chrono NaiveDateTime. Registered under risk, which is what the RE-001 owner table gives (rule: inventory). The owning type of the per-user map is not established here, and the callers are dex-registry functions. Names (Holder, Rec, Time, touch) are stand-ins.

**Model.** The owner is a repr(C) stand-in that puts the map at +0x60. The record fields other than the time are layout stand-ins of the right size.

**Build devices.** codegen-units is 4 in Cargo.toml. other_entry (a second or_default user) and other_get (a get user) are harness functions. Trials outside this packet log, not counted as evidence: without the two harness functions the body is 740 bytes; with 1 codegen unit (both a for loop and the into_iter().for_each form) the cleanup calls drop_in_place of the set IntoIter (495 bytes); with 16 codegen units the body is 500 bytes but differs. A plain for loop was not tried at 4 codegen units.

## Reproduce

```
python3 research/work-items/RE-007-i3916-risk-user-time-touch/verify.py
python3 research/work-items/RE-007-i3916-risk-user-time-touch/verify.py --rebuild
python3 research/work-items/RE-007-i3916-risk-user-time-touch/callers.py
python3 tools/run_tests.py --only tests/test_risk_user_time_touch_115.py
```
