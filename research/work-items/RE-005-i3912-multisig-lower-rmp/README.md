# RE-005 #3912 · Lower owned MessagePack MultiSig at 0x2d452c0

Component action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 80ec0ff75d, serializer source df04e8870d. All addresses are ELF VAs.
Can the lower arm reproduce its own string writer and signature collection?

## Evidence

At 0x2bcbbf0+29 the dispatcher references a signed displacement table at
0x6095dc. Entry 52 selects 0x2bce0e7. The 106-byte block advances RSI by
eight, loads Action, MultiSig, type and multiSig with lengths 6, 8, 4 and
8 and calls 0x2d452c0 at 0x2bce14c. The source block has the same fixed
bytes and literals but begins 43 bytes earlier relative to its caller.
The two 106-byte blocks are in [comparison.json](comparison.json).
The target FDE spans [0x2d452c0, 0x2d45775).

Of the 24 displacement fields, five point at signatureChainId,
UnvalidatedCollection, multiSigUser, outerSigner and action. Five calls at
+109, +133, +666, +731 and +792 reach 0x25e8bf0. The integer formatter
at +325 reaches 0x2631340. The collection call at +442 reaches 0x226e9f0,
whose four signature edges reach 0x2dd30f0. At +691 and +752 separate
address wrappers reach 0x24a5850 and 0x2425640. At +812 the action
recurses into 0x2bcbbf0. Nine reserve calls reach 0x231e050. Offsets
here identify the displacement, one byte past each E8.

## Implementation and comparison

[build.sh](build.sh) takes the MIT [upper arm](../RE-005-i3912-multisig-owned-rmp/)
experiment from 24 to 14 codegen units in the rustc steps. It preserves
the pinned RE-010 Cargo harness, ThinLTO, two 20-byte wrappers, inline
nested payload, and outlined rmp-serde newtype writer. The 24-unit
object matched the same outer body but had a 532-byte write_str with
an outlined Marker call. Its target 0x41c6610 belongs to the other
arm. All 19 call destinations differ between copies. With 14 units the
650-byte writer has eight reserve calls and a memcpy GOT call. All
614 fixed bytes match 0x25e8bf0. This is a build witness, with no
inference of the original CGU count or source names.

One new relocation-qualified FDE, zero raw-equal, zero unmatched in the
one-window claim. The [compiled bytes](bodies.bin) are identical to the
upper packet's outer object bytes. The two clean builds reported here
independently recover the lower helper graph. 1111/1205 bytes agree raw
and 1109/1109 outside five PC32 and 19 PLT32 fields (four bytes, addend
-4). Each literal is compared. No upper copy or helper is registered here.

[check.py](check.py) follows PLT32 edges through 12 unique helper FDEs
including write_array_len, Marker, SerializeSeq::end, Signature, write_uint
and finish_grow. The two compiler instances each of Signature and
serialize_uint converge on one target each. The report retains their
full names, all operand destinations and raw difference offsets. It
compares CIE, CFI and LSDA for all 13 functions. CFI padding deltas
are zero. Collection and end have 44 and 28 LSDA bytes. The checker
verifies the dynamic entries for memcpy and _Unwind_Resume. The only
remaining internal PLT32 edge outside this set is the recursive dispatcher.

## Reproduce

From repository root with git history, the locked Cargo cache, Rust
1.95.0, Python 3.12 and pyelftools 0.33, use fresh output directories.

```sh
p=research/work-items/RE-005-i3912-multisig-lower-rmp
for n in c d; do
  bash "$p/build.sh" "work/low22$n"
  python3 "$p/check.py" --objects "work/low22$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) uses two existing independent dependency
caches from [priced-template](../RE-005-i3912-priced-template/) via
the optional second build argument. The shared Address control gives
1176 bytes. Other controls reject a shifted caller, altered keys, first
and last byte changes, call opcode flips and truncation. No driver or
captured executable was run. No keys or signing operations were used.

## Remaining gaps

The emitted dispatcher is 10570 bytes versus 10613. The hex GOT slot
0x64e4d08 resolves to 0x2eabb50, 398 bytes versus 558 for this harness.
The [vendor census](../RE-002-node115-vendor-census/) separately
attributes the target to impl-serde. Other indirect allocator and panic
calls and data placements remain open. The arm has no vtable operand.
No linked identity or gate change. Next compare the dispatcher using
the separately recovered impl-serde formatter and the TWAP arm.
