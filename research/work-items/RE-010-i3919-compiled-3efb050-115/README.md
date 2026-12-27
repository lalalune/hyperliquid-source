# RE-010 #3919 — Exchange JSON map stack uses by field

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static MIT data proof. Base 3a2ab957b183a2955a8848616ff36a956d078d9c.
The input packets are unchanged at 8bf9867cbffe32a5f335b85e251438a00fc1a71a.
All changes confined to this directory.

## Evidence

Does the change of by-value consumers in
[exchange.rs](../RE-010-node115-exchange-map-readers/harness/l/src/exchange.rs)
explain which fields stage through the two large slots? Use the retained
rustc 1.95.0 object bodies in [the reader packet](../RE-010-node115-exchange-map-readers/)
as a paired comparison. Its first and second RMP builds differ by wa versus
wb at 14 units. The JSON baseline is first_json (wa with bare_reserves).
All three are unlinked bytes with function-relative offsets. Node addresses
are ELF VAs. Replay checks the FDE at file offset 0x1271c44, decodes the
entire 0x3efb050..0x3f0dfaf body and checks all 59 dispatch entries against
[the owner table](../RE-001-i11362-w01-exchange-json-map-owner/fields.tsv).

From each dispatch entry take the linear prefix through the first unconditional
jump or second call, taking the non-whitespace branch after BT and falling
through other conditional branches. This measures emitted code even when an
earlier guard makes a later branch unreachable. The four digits per log row
indicate second-call presence in RMP wa, RMP wb, JSON wa and target order.

* Transferring the RMP change in second calls excluding memcpy to JSON raises
  field agreement from 53/59 to 59/59. Fields 35, 36, 40 and 48 lose calls
  and write directly at guard+16 (tail pointer), guard and guard+8 (words).
  Including copies in the XOR transfer fails on field 3.
* Fields 21 and 34 gain indirect calls at 0x3efdbd2 and 0x3efd04e.
  Both reach the RMP wb binding for _rjem_sdallocx via 0x64df4a0, checked
  against RELATIVE addend 0x635de30. The old-value load through call
  sequences agree in 60/72 and 56/68 raw bytes, 60/68 and 56/64 excluding
  only the call disp32. All 92 fixed bytes agree after additionally excluding
  three branch and two stack disp32s per sequence. Stack offsets relative to
  the guard are 0 and 8. Branch destinations remain unproven. Swapping the
  48- and 56-byte row arithmetic, flipping an arithmetic byte or corrupting
  the GOT operand fails the corresponding check.
* Baseline final copy sources are RSP+0x950 and +0x1508 versus +0x940 and
  +0x14f8. Compare direct RSP operands by mnemonic and displacement relative
  to the smaller slot, including LEAs. The large slot begins 3000 bytes later.
  Of 59 prefixes, 54 agree. Omitting small-slot aligned staging on fields
  losing a noncopy call predicts 55. Only field 48 changes. The retained
  validator_l1_stream_tracker stores three vectors and two blocks reload
  them to the same destination (+0x318 with tail +0x328). One block follows
  the guard directly. The other is associated by operands only. This accounts
  for the 30 versus 21 aligned moves in the small slot. The target writes
  directly through +0x410. Forcing the extra staging would contradict it.
* Remaining differences are specific. spot_books moves four uses from the
  large slot to the small one. lhvt, advt and msc each gain a small-slot LEA.
  Full direct counts are 472/662 versus 470/678. Prefix counts omit later
  blocks. These observations do not explain LLVM's pre-frame use counts.

## Reproduce

From repository root with Python 3.12.14 and Capstone 5.0.7 on macOS arm64.
Both logs include the common controls. The selected mode changes the prediction
and raw object prefixes. The tests are retrospective.

```sh
set -e
p=research/work-items/RE-010-i3919-compiled-3efb050-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
for mode in baseline wb; do
  python3 -IB "$p/replay.py" "$mode" | diff -u "$p/$mode.log" -
done
```

No new Rust build. The failed four-unit JSON object is absent and rebuilding
the full ThinLTO graph is outside the bounded build scope. The 2,296-byte
reported mismatch remains open. The comparison supports wb consumer selection
but cannot isolate the reserves wrapper or prove source types. Next inspect
the spot_books return slot before frame lowering in that build. No claim of
full reader, helper, data, vtable, unwind, relocation or ELF identity.
No registry or gate changes. Identity remains false.
