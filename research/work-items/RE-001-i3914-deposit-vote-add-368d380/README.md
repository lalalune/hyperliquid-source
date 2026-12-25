# RE-001 #3914 · Vote on a bridge deposit: 0x368d380

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Question: which source form of the signature tracker's `add` gives the instance with two signer kinds and two payload sizes?

## Result

| FDE | Bytes | Raw equal | Outside 37 fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x368d380,0x368e2dd) | 3,933 | 3,806 | 3,785/3,785 | matched |

[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, default codegen units, no
registry dependency, no LLVM option. [check.py](check.py) compares the complete FDE, resolves every field, requires one name
per place and one place per name, and that changing one unmasked byte fails. The same generic source also gives the sibling
0x368acd0 (3,316 B, matched before by RE-011-i3917-bridge-signature-trackers); each build checks that as a control. It is not
credited here. [test_packet.py](test_packet.py) repeats the checks on the committed body. [offline.log](offline.log) has two
builds with empty cargo homes and equal output.

**No callee is credited.** windows.json lists each compiled callee against the function its call reaches. The map entry,
insert, iterator and quorum functions are stand-ins and differ.

## Observations

* Own panic location l1/src/raw_signature_tracker.rs:231:9, as in the other instances (component l1-shared).
* The key is 64 bytes, the voted value 32 bytes with alignment 8, and the vote carries no signature. Signers are an optional
  32-byte key and an optional 20-byte key.
* A 32-byte signer must be in the map of the current epoch; a 20-byte signer must be in the ordered set.
* The current signer is held as a tag, bytes 0..20 and bytes 20..32. The tag is stored before the two parts.

## Inferences

* The votes are for bridge deposits. Names are ours.

## What the match depends on

* `add_all` takes the two-option signer struct itself. Earlier probes took a trait with an `all()` method (packets RE-011
  above and RE-010-node115-hash-signature-tracker-add-537aa60). Then rustc cannot inline `Chain::next` into the generic loop.
  LLVM simplifies `next` alone first and copies 32 bytes from offset 1 of the item, so the item is never split at byte 20.
* The signer kinds are `Copy`. With `Clone` alone the loop variable is copied once more and the tag is stored last: 48 bytes.
* The sibling instance must stay in the build. It is a second user of the shared map code and decides what is inlined.

## Limits

Unwind data is not compared. The twins 0x537aa60 and 0x537b870 (3,591 B) do not match yet: the same source gives the right
length, and 65 bytes differ, all in the block that builds the result, where the digest is copied at another point.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-deposit-vote-add-368d380/check.py
python3 -B research/work-items/RE-001-i3914-deposit-vote-add-368d380/check.py --rebuild work/dva
python3 -B -m unittest research/work-items/RE-001-i3914-deposit-vote-add-368d380/test_packet.py
```
