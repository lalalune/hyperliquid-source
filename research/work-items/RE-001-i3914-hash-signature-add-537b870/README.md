# RE-001 #3914 · Signature over a hash, tracker add: 0x537b870 and 0x537aa60

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Question: what was left of the 65 bytes by which RE-001-i3914-deposit-vote-add-368d380 missed these two functions?

## Result

| FDE | Bytes | Raw equal | Outside 33 fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x537b870,0x537c677) | 3,591 | 3,468 | 3,459/3,459 | matched |
| [0x537aa60,0x537b867) | 3,591 | 3,468 | 3,459/3,459 | matched, same compiled function |

[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, default codegen units, no
registry dependency, no LLVM option. It compiles the function once; [check.py](check.py) compares that body with both FDEs,
resolves every field, requires within each FDE one name per place and one place per name, and that changing one unmasked
byte fails. The same generic source also gives 0x368acd0 (3,316 B), 0x368d380 (3,933 B) and 0x368e2e0 (3,020 B), matched
before; each build checks them as controls. They are not credited here. [test_packet.py](test_packet.py) repeats the
checks on the committed bodies. [offline.log](offline.log) has two builds with empty cargo homes and equal output.

**No callee is credited.** windows.json lists each compiled callee against the function its call reaches. The staking
lookup, map insert, entry, iterator and quorum functions are stand-ins and differ.

## Observations

* The two FDEs have equal bytes outside the fields. Five callees differ in address: the entry and the or-default function
  of both maps, and the collect of the ten oldest keys.
* The result is 96 bytes: two 24-byte vote maps, then the 32-byte agreed digest, the same layout as before.
* The digest is stored to the result before the first map clone is moved there.

## What the match depends on

* The add returns one struct with the digest and the two vote maps as separate fields. Before, it returned a pair of a
  vote record and the digest; the cloned record was then moved as a whole, and the first map was copied before the
  digest. Wrapping the pair in a struct changes nothing; swapping it to (digest, record) breaks all instances.
* The first map clone goes through a local. Without it the function is 3,548 bytes.
* 0x368e2e0 must stay in the build as a user of the shared map code for u64 keys. Without it the length is 3,360 bytes.

## Inferences

* Names are ours. That the node's source has such a struct follows only from the store order.

## Limits

Unwind data is not compared.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-hash-signature-add-537b870/check.py
python3 -B research/work-items/RE-001-i3914-hash-signature-add-537b870/check.py --rebuild work/hsa-replay
python3 -B -m unittest research/work-items/RE-001-i3914-hash-signature-add-537b870/test_packet.py
```
