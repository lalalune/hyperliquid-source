# RE-005 #3912 · CancelByCloid pretty sequence at 0x4607a90

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison. One vendored serde_json sequence writer. The question
is how the cancels array handles zero elements and projects each record.

## Observed edges

The 0x36aef70 FDE passes Action, CancelByCloid, type and cancelByCloid
at 0x36afdef to 0x46c9640. The 780-byte callee passes CancelByCloidAction
to 0x471ba50 and the seven-byte key cancels to 0x4713ba0. After the
separator it passes the delegate and payload pointer to 0x4607a90 at
0x46c9703. The compared .text FDE is [0x4607a90, 0x4608128).
Offsets below are decimal from its start.

* +28 and +37 load the base pointer and count at payload bytes 8 and 16.
  After checking indentation overflow the writer saves the increased
  level, clears the value flag and writes an opening bracket at +73.
  At +87 count zero branches to +1230, which restores the saved level.
  A capacity check precedes the closing bracket at +1247.
* +93 and +102 form the end pointer as base plus count times 20.
  +157 advances by 20. The first element gets a newline. Later elements
  get comma and newline. The writes are at +212 and +280.
* +462 reads a dword at element byte 16. The first key call at +482 uses
  asset and length five. Decimal conversion at +554 targets 0x46ef430.
  The second key call at +630 uses cloid and length five. At +713 and
  +718 the output and input lengths are 34 and 16. The call at +736
  to 0x3ee7590 uses the element base for input.
* The pointer loaded into rbx from 0x64df508 at +113 is used for copies
  at +349, +599, +893 and +1368. Its dynamic relocation is memcpy
  GLOB_DAT. No vtable calls were observed in this body.

## Reconstruction and controls

[driver.rs](driver.rs) models a vector of records with a 16-byte ID
followed by a u32 asset. It uses the project's raw hex serialization
and retains the map key, map entry, encoder and reserve roots. This
evidence concerns the writer on valid inputs. It does not establish the
original Rust type, validation policy or decoding.

[build.sh](build.sh) uses the RE-010 rmp0814 lock and temporary copies
of serde 1.0.229 and serde_json 1.0.154. It applies the profiles from
[ForceIncreaseEpoch](../RE-005-i3912-pretty-force-epoch/profile.py) and
[bridge entry](../RE-005-i3912-pretty-bridge-entry/profile.py).
[profile.py](profile.py) uses a shared borrow for opening the array and
finishing a known empty array. The pretty formatter can then restore
the preceding indentation level without another checked decrement.
The normal nonempty sequence still closes through the formatter.
No vendor tree edits. The compiler settings are rustc 1.95.0, ThinLTO,
checked overflow, two codegen units and inline hint threshold 225.

Two fresh builds give identical [object bytes](bodies.bin) and
[comparison records](census.json). The raw match is 1,560/1,688.
Both object and linked comparisons match 1,556/1,556 outside 33 actual
PC32, PLT32 and GOTPCREL four-byte operands with addend −4. CIE, FDE
length, range and CFI bytes match excluding CIE distance and initial PC.
Neither has LSDA. Separate writer borrows keep the length but change
118 unmasked bytes, including extra writer and length loads on the empty
path. Replay rejects truncation and flips one bit in each byte. Changes
inside the mask redirect resolved operands.

## Limits

The panic helpers agree outside their own relocations. The decimal
converter differs at +276 and +277. Reserve, key and address encoder
have compiled/node lengths 127/142, 1,046/520 and 300/260. Diagnostic
paths and lines differ. Caller, nested helpers and external code receive
no new credit. Linked addresses, deeper dependencies and whole-ELF
equivalence remain open. No acceptance gate change.

## Reproduction

From the repository root with fresh directories and cached locked
dependencies. [offline.log](offline.log) gives the tool versions and
comparison output. Neither ELF is run.

```sh
d=research/work-items/RE-005-i3912-pretty-cancel-sequence
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/lane29/ca
bash "$d/build.sh" work/lane29/cb
python3 -B "$d/census.py" --builds work/lane29/ca work/lane29/cb
python3 -B "$d/census.py"
```

For regeneration append `--write` to the two-build comparison and
refresh the manifest. Initial registration uses `python3 -B "$d/register.py"`
and `make catalogue` on an unregistered base.
