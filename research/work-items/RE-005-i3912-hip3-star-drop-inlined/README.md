# RE-005 / #3912: which `Hip3StarOperation` layout gives the 277-byte drop at `0x5954ed0`?
- Component ID: `action-wire`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (body, frame, referents); inference (Rust names)
- Scope: one drop function. Callees are compared but not claimed. No progress gate is requested.
## Result
`0x5954ed0..0x5954fe5` (whole FDE `0x138fb30`), 277 bytes, equals `core::ptr::drop_in_place::<Hip3StarOperation>` outside seven
relocation fields; 253 bytes are raw-equal. CIE, CFI and LSDA agree. The only direct branch to it is the tail jump in the `Action` drop
`0x59520e0`, which is registered elsewhere.
The first-party model needs one change (`actions.patch`): `CancelAll { assets: Option<UnvalidatedVec<AssetWire>> }`. The registered 290-byte
drops of `RE-005-i3912-hip3-star-drop` ask for the same optional field; here it is confirmed by a second, differently inlined body.
## Reproduce
From the repository root, rustc and cargo 1.95.0, offline, no target code executed:
```
bash research/work-items/RE-005-i3912-hip3-star-drop-inlined/build.sh work/hip3-star-1   # about two minutes
python3 -B research/work-items/RE-005-i3912-hip3-star-drop-inlined/check.py --build work/hip3-star-1
python3 -B research/work-items/RE-005-i3912-hip3-star-drop-inlined/check.py
```
Two fresh builds in different directories gave the same `census.json` and `bodies.bin`. `offline.log` is the output of the last command.
## Checks
- Positive: whole FDE, CIE, CFI and LSDA equality; every relocated field resolved.
- Corruption: a changed fixed byte and a changed LSDA byte are rejected.
- Negative: the 285-byte drop `0x230dfa0`, the 290-byte drop `0x26b2ba0` and the stored 290-byte body of the earlier packet are different bodies.
## Gaps
- `0x230dfa0` (285 bytes, called from the open `Action` drop `0x2309b80`) is not reproduced: its `Order` arm tests the capacity
  with `cmp; je; test; je` where this build has one signed branch.
- The codegen-unit count (8) is fitted and stands in for the node's own partition.
