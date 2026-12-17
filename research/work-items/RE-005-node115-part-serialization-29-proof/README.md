# RE-005 #3907 · Prefix of the #115 caller at 0x2cdc130

Serialization, part-serialization-29. Linux AMD64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 9ec5f780ecdb112366fdb99e1096568d990782c7. All addresses are ELF virtual addresses.
The prior RE-005-node115-bincode-vec-decode packet left the caller and concrete
element function outside its comparison. The crate has one library unit and
no external Cargo dependencies. Its scalar reader, u64 varint and generic Vec
logic already support this layout. The existing vec_decode tests supply a
synthetic word callback. This change adds the actual two-field composition
to src/node115-bincode-container-codec/src/lib.rs and exercises it in
tests/prefix_2cdc130.rs. Writers and unrelated scalar types are unchanged.

## Observations

The verifier reads .eh_frame, decodes seven extents with Capstone x86-64
and checks direct jump targets within each extent. It checks the next field
entry separately. See offline.txt for selected bytes, instructions and xrefs.

* At 0x2cdc130 the decoder is saved in r12. With accounting enabled the
  first charge rejects values above MAX-20 before storing. It stores the sum
  before comparing the limit. Short input reports 20 minus available without
  moving the slice. Success advances by 20 and reads overlapping dwords at
  offsets 0 and 3, a qword at 7, a dword at 15 and a byte at 19.
* The LEA at 0x2cdc1c7 supplies 0x2e4c0d0 in rdx for the call at
  0x2cdc1d6 into 0x232c3c0. This routine saves rdx in r14, calls
  0x2cd7ac0 for length, shifts by five for the charge and refunds 32
  before calling r14. The wrapper calls 0x2cd7ca0, whose short path
  computes 32 minus remaining and whose success advances by 32.
  Tag 0x12 in the vector result proceeds to 0x26e2c30 at 0x2cdc1ff.
  Other tags branch to the error copy at 0x2cdc2b5.
* With marker 254 after the first field, eight bytes remaining takes the
  slow call through slot 0x64e6c38 and consumes the marker. Nine takes
  the peek path without consuming it. Entry 3 in each signed relative
  jump table leads to argument pairs (3,4) and (2,4) respectively.
  Both calls resolve to 0x5822700 which writes tag 3 and the two bytes.

## Interpretation and limits

Model the fields as opaque [u8;20] and Vec<[u8;32]>. The integer enum
mapping gives U64 versus U32 expected and U128 found. For count two the
charge thresholds are 20, 28 and 92, while complete wire reads end at
20, 21, 53 and 85. The test crosses cuts 0 through 86 with limits 0
through 93 (8,178 cases), checking errors, charge, remaining slice and
success data. It also checks initial overflow and both corrupt marker
paths. A one-bit mutation of the LEA displacement must fail callback validation.

This is a partial semantic reconstruction using static observations and
Rust tests. No node execution, compiler identity, masks, new registerable
byte windows or gate credit. The later fields, schema names, full caller
CFG, cleanup, allocator and other relocations remain outside this check.
Next trace 0x26e2c30 before extending the prefix.

## Evidence

- Change types: non-ui
- Test results: From repository root on Boat Linux AMD64 run the following.
  The integration reviewer handles the full suite.
- Proof of change: The previously unbound prefix now has a tested Rust decoder.
- Runtime logs: offline.txt records verifier stdout including tool versions,
  comparison inputs and offline Rust results. No captured code runs.

```sh
make doctor
make verify
d=research/work-items/RE-005-node115-part-serialization-29-proof
python3 -B "$d/verify.py" >work/p29-replay.txt
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
