# RE-005 #3912 · Buffered UnvalidatedHip3DeployerFee reader 0x3a54680

- Component: action-wire (the generic body is serde code, so the window carries `dependency: vendored-crates`)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static comparison only. No captured code was executed. No gate change.

`RE-002-node115-deps-wave-deployments` has a probe with this type but no match for 0x3a54680..0x3a551a0 (2848 bytes).
Which build setting separates the two?

## Result

The ThinLTO import limit, as in [RE-005-i3912-buffered-dex-vote-match](../RE-005-i3912-buffered-dex-vote-match/). The
unchanged probe with 16 codegen units and `-import-instr-limit=300` gives the target length. All 2592 bytes outside 64
four-byte relocation fields agree (2620 of 2848 raw). CIE, CFI program and LSDA agree too. Nothing is rewritten or filled in.
With LLVM's default limit of 100 the body has 2909 bytes (`control.log`).

## Observations

- `ContentDeserializer::deserialize_struct` with the expectation `struct UnvalidatedHip3DeployerFee with 2 elements` and the
  serde_json error type. FDE 0x1232db8, LSDA 0x2e4bd0.
- One direct call at 0x3b73720 in 0x3b73620, a registered `MapDeserializer::next_entry_seed`.
- The probe type is `{ scale: string newtype, growthMode: bool }`, established by the earlier packet.
- 19 of 20 helpers agree outside their fields in the same build. The remaining one is jemalloc's `sdallocx`, for which the
  probe has a 6-byte stand-in. No credit is taken for helpers.

## Inference and unknowns

The limit is a build device that reproduces the inlining. It does not show that the node was built with this option.
Units and accepted range of `scale` stay open.

## Controls

`check.py` changes each byte (outside the fields it must fail, inside it must not), drops a field, and shifts and extends the
extent. `control.log` is the build at the default limit.

## Reproduce

Python 3.12, pyelftools, cargo 1.95.0, from the repository root:

```sh
p=research/work-items/RE-005-i3912-buffered-deployer-fee
bash "$p/build.sh" work/fe1; bash "$p/build.sh" work/fe2; bash "$p/build.sh" work/fe100 100
python3 -B "$p/check.py" --build work/fe{1,2}/release/deps | diff "$p/offline.log" -
python3 -B "$p/check.py" --control work/fe100/release/deps | diff "$p/control.log" -
python3 tools/run_tests.py --only tests/test_action_wire_buffered_structs_115.py
```
