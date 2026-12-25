# RE-001 #3914 · Hash signature tracker, add one signed hash: 0x5afa7f0 and 0x5afadd0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Question: what do the two twin callers of the vote
insertion 0x537b870 / 0x537aa60 do, and does one generic source give both?

## Result

| FDE | Bytes | Raw equal | Relocated | Outside fields | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| [0x5afa7f0,0x5afadc3) | 1,491 | 1,401 | 116 | 1,375/1,375 | matched |
| [0x5afadd0,0x5afb3a3) | 1,491 | 1,400 | 116 | 1,375/1,375 | matched |

[harness](harness/) is independent Rust, rustc 1.95.0, opt-level 3, overflow
checks, ThinLTO, no external crates. Both windows are instances of one generic
function. [check.py](check.py) compares complete FDEs, decodes all 29 relocated
fields of each window in the target and requires each to lead to the thing named
in the build (tables at its top). Two controls must fail: one changed unmasked
byte, and each body against the other twin. [offline.log](offline.log) has two
builds with identical bodies.

Limits of the comparison: callee bodies are opaque stand-ins and are not
compared. The four Locations are paired by call site (the probe's own file and
lines against the target's), not equal text. The vtable is compared by size and
alignment only. Unwind tables are not compared.

## Observations

* The function reads an item by pointer: row pointer +0, height +8, 32-byte hash
  +16, signed payload +48. It returns tag 0x1a2 with a bool at +2, or tag 0x95.
* Steps, in order:
  1. 0x3c3a3f0 returns a bool for (state, kind byte, payload).
  2. If the started byte +0x90 is clear, that bool is set and the height equals
     the word at +0x10 of the last argument, the hash is stored at +0x92 with
     its presence byte at +0x91.
  3. 0x3c3d240 returns an optional 20-byte value, kept only if the ordered set
     at state+0x30 holds it.
  4. 0x36ca5b0 returns a 32-byte value or an error; an error is dropped.
  5. With neither value: `false` if the bool from step 1 was set, else 0x95.
  6. 0x57c9430 / 0x57c96c0 returns an optional vector of 32-byte values. If
     present, code 10 / 11 is reported and the vector is freed.
  7. 0x537b870 / 0x537aa60 inserts the vote and may return a 96-byte record.
  8. With a record: report the same code if its hash at +0x40 differs; raise the
     word at +0x80 to the height; force the lazy static at 0x64f01c0; insert the
     12 bytes at +0x60 of the last argument under the height into the map at
     +0x60; if the height equals the word of step 2, set the started byte and
     clear the pending hash; call 0x5376540 / 0x5376f80 with height - 50,000
     (saturating) and drop its vector; drop the record.
  9. The bool result says whether there was a record.
* Locations name `l1/src/abci/hash_signature_tracker.rs`: 107:28 and 123:32 for
  the reports, 174:42 for the map insert, 184:22 for the last call.
* Outside relocated fields the twins differ only in the report code, 10 or 11.

## Inferences

* Names are ours, except the file. The optional 20 bytes read as a validator
  address, the 32 bytes as a recovered key, the record as a completed quorum,
  the last call as pruning old heights.
* Source details the match depends on: the early return tests both options in one
  pattern; the row and hash are cloned for the insertion; the set is wrapped once
  and passed on by reference; the callees may unwind. With stand-ins that cannot
  unwind, LLVM drops their landing pads and the body is 2 instructions short.
* The error is 112 bytes (13 words of payload fit the stack slot; 5 or 14 do not)
  and has 418 variants, from the absent-error tag 0x1a2.

## Unknowns

Error variants and payload types, the first 96 bytes of the tracker, most of the
state, context and last argument, what the lazy static holds, and the callers.
Field order is fixed with repr(C) in the probe; the original may differ.

## Replay

From the repository root, with fresh directories. Static comparison only; no
built program or node is run. Needs Python 3.12 and pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-signature-tracker-add-5afa7f0/check.py
python3 -B research/work-items/RE-001-signature-tracker-add-5afa7f0/check.py --rebuild work/signature-tracker
```
