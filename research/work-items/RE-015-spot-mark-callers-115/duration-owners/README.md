# RE-015 #3909 • Which fields reach the duration tuples?

Global configuration, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 54c4f519809f9e7a1abfc5ca6f993586f4aeef36. Static ELF VAs, hex.
Selected parent FDE 0x25d5e70..0x25d63b1 → 0x22096a0..0x22099df → 0x2288020.

## Evidence

Change types: non-ui

Proof of change: tuple-consumers ended at three price-key tuples with
duration values. Two distinct field names reach each through these paths.
Columns give entry VAs. Only pxdg uses the optional adapter.

| pxdg parent | adapter | mpcg field | shared iterator | tuple |
|---|---|---|---|---|
|25d5e70|inlined|2e49310|22096a0|2288020|
|25d63c0|2a80bc0|2e48b30|2265670|2288020|
|366ff50|433db50|391a550|4135360|41be5b0|
|366fbf0|433da60|391ad00|4190f90|41be5b0|
|50bbd70|5a02110|520bba0|528bbf0|5319a20|
|50bba10|5a02020|520d3d0|5299f70|5319a20|

At 25d5e91 the unsigned comparison of [RSI+90] against one followed by
MOV 4 and SBB 0 selects three fields for zero and four otherwise.
25d5ea4 checks serializer byte +1b before the calls to 25e7540 or
25e7c10. In named mode the little-endian stores spell ktm, utl, roc.
25d6191 skips the fourth writer on zero. Otherwise 25d61a1 supplies
a4 and 25d61b8 references four bytes at 459efc (pxdg), followed by
iterator setup from +78. The alternate serializer at 25d63c0 uses
byte +b, references the first three names at 5f1772/75/78, and passes
+78 through 2a80bc0. All six parents share the count and omission rule.

In contrast 2e4934c stores mpcg directly after a4 and 2e48b4e
references 45a06c with length four. These take a field pointer already.
2209879 advances contiguous entries by 48 bytes and 2209885 forms the
value at key +16. 220981b and 22098b5 pass the pair to 2288020.
The other iterator family includes a buffered path at 22658be.
This is field attribution, without expanding abbreviations or assuming
either collection is a global default or the funding-error guard.

## Reproduce

Test results: Python 3.12.3 and Capstone 5.0.7 x86-64 detail mode on Linux.
From root with authenticated artifact and repository tools run

```sh
q=research/work-items/RE-015-spot-mark-callers-115/duration-owners
python3 "$q/replay.py" | cmp - "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log records full half-open .eh_frame extents, file
offsets and raw hashes, field bytes and decoded instructions (iterator
output limited to calls, stride leads and tuple call neighborhoods).
All 23 bodies decoded completely. All 26 E8/E9 candidates in .text
to 14 selected destinations are calls at the expected offsets. Flipping
one displacement bit per body fails validation in all 23 cases.
No masks, target execution, source comparison, registration or gate claim.
Indirect callers, dynamic overrides and underlying collection ordering
remain open. Next recover the shared optional time encoding.
