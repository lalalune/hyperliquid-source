# RE-005 #3912 · Indented-JSON retracement writer with a shared px writer

Action-wire, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was never executed.

## Result

One previously uncompared function, 0x2915860..0x2915c47 (999 B), is the
`Serialize` of the `TrailingStopOrderAction` retracement enum for
`serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`. The probe in this packet
compiles to a 999-byte body that equals #115 at every byte outside its 20
relocation fields (919 raw-equal bytes). Filling the 20 fields with the
destinations below gives all 999 bytes of #115. CFI: 24 equal rows, no LSDA in either.
One window is registered (component action-wire). Nothing else is credited.

## Observations (binary)

* Caller path: 0x2916700 (`TrailingStopOrderAction` indented writer, already
  registered by RE-010-alt-action-serializers) calls the struct-field writer
  0x293b730 at 0x2916807; 0x293b730 loads the 11-byte key `retracement`
  (0x293b744) and calls 0x2915860 at 0x293b78a.
* 0x2915860 tests the dword tag at `[rdi]`. Tag 1 tail-jumps (0x291589a) to the
  shared newtype-variant writer 0x2837720 with key `px` (2 bytes). The other arm
  writes `{`, the indent, `"pct": "<string>"` and `}` inline (the String pointer
  and length are at +16 and +24).
* 0x2837720 is also called from the `SetBole` indented writer (0x28e4f47 in
  0x28e4b90) and from the `VoteGlobalAction` indented writer (0x28f2d77 in 0x28f20d0).
* The sibling 0x51a0eb0 (1736 B, RE-005-i3912-retracement-json) inlines both arms.

## Method

`probe.rs` is the RE-005-i3912-retracement-json probe (two transparent String
wrappers `Pct` and `Px`) plus two enums, `Other` and `Third`, whose indented
writers also serialize a `Px` newtype variant. They are a build device that
reproduces the extra callers of 0x2837720 seen in the node; their names and keys
are not claims about #115. `compare.py --build` copies the locked
RE-010-alt-action-serializers harness to `work/`, adds the probe as a binary and builds it
with rustc/cargo 1.95.0, `--release --locked --offline`, 16 codegen units, ThinLTO
as in that harness, `-C save-temps`.

Relocation fields are placed from #115 operands and each destination is checked
against something independent of 0x2915860:

* PLT32 calls (0x231e050 reserve, 0x25bf330 `format_escaped_str_contents`,
  0x2837720 newtype-variant writer): the compiled helper the probe calls there
  has the same length as the #115 function at the destination and equals it outside
  its own relocation fields.
* PC32 strings `pct` / `px` (0x5ff46b, 0x5ff46e): the bytes the object refers to.
* The panic `Location` (0x6440c20): serde_json `ser.rs`, line 2022, column 9 in both.
* GOT slots: 0x64df508 is the `memcpy` GLOB_DAT slot; 0x64df520 resolves to a
  function whose message is `attempt to add with overflow`.

`compare.py` also checks that moving any one destination by 8 or flipping the
first opcode is rejected. The values in the relocation fields therefore come from the target
and are checked, not linked independently.

## Controls and determinism

`offline.log` is the raw log: toolchain versions, the build and comparison, and the
control. The control (`--control`) builds the unmodified RE-005-i3912-retracement-json probe in the
same harness and gets writers of 615 and 1736 bytes, no 999-byte one. Without the extra callers
the px arm is inlined. Two separate builds produced the same `comparison.json`,
`unlinked.bin` and `bodies.bin` digests.

## Inferences and unknowns

* The real names of the two wrapper types, and of the crate holding this
  instance (the 0x28e..0x293 range that also holds the SetBole and VoteGlobalAction
  indented writers), are not known.
* That the shared writer is the `Px` instance follows from the tail jump with key
  `px` and the three callers. The real reason the node has two more callers is the SetBole and
  VoteGlobalAction payloads, which this probe does not model.

## Reproduce

    python3 research/work-items/RE-005-i3912-retracement-pretty-shared/compare.py $TMPDIR/build --build
    python3 research/work-items/RE-005-i3912-retracement-pretty-shared/compare.py $TMPDIR/control --build --control
    python3 tools/run_tests.py --only tests/test_retracement_pretty_shared_115.py
