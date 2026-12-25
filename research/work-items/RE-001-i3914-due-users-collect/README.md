# RE-001 #3914 · Users kept at a step, collected in parallel: 0x2a8ccc0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Question: what does the 1,653-byte rayon body called from 0x2be4066 compute?

## Result

| FDE | Bytes | Raw equal | Outside 25 fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x2a8ccc0,0x2a8d335) | 1,653 | 1,554 | 1,550/1,550 | matched |

[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, no registry dependency.
rayon 1.10.0, rayon-core 1.12.1, indexmap 2.7.1 and hashbrown 0.15.2 are the copies already vendored under `src/`,
unchanged; `harness/deps` holds only manifests. [check.py](check.py) compares the complete FDE, resolves every field,
requires one name per place and one place per name, and that changing one unmasked byte fails.
[test_packet.py](test_packet.py) repeats this on the committed body. [offline.log](offline.log) has two builds with empty
cargo homes and equal output.

One field is the thread-local load of the hash keys: the object has `mov rbx,[rip+GOTTPOFF]`, the linked node
the immediate -0x450. byte_progress.py checks this rewrite by name (`gottpoff-ie-le`).

**No callee is credited.** windows.json lists each compiled callee against the item the node reaches. The parallel bridge
helper 0x29f97e0 (903 B) differs: the lookup that its leaf calls is a stand-in here.

## Observations

* Arguments: result slot, a Vec by reference, a pointer to a u64, a pointer to a large state. The Vec's pointer and length
  go to the bridge helper with the two other pointers as the closure.
* The helper returns a linked list of Vecs with 20-byte elements. Their lengths are summed with an overflow check, a table
  of that capacity is made, and the random keys are read from the thread (std `RandomState`).
* For each Vec: reserve its length, or half of it rounded up when the map is not empty; hash 20 raw bytes with SipHash-1-3,
  no length; insert without a value.
* In the leaf 0x24e5f90 rows are 96 bytes with the 20-byte key at +0x48. A key is pushed when its bytes 12..20, read as a
  little-endian u64, modulo 40 differ from the u64 argument (jne at 0x24e6005), or one of five lookups through 0x2c32960
  with kinds 0 to 4 finds something, or the IndexMap at state+0x3c58 has it. Only a key in the slot with none of these is left
  out (je at 0x24e60b5). Earlier versions of this packet stated the reverse; the body of 0x2a8ccc0 is the same for both.

## Inferences

* The source is `rows.par_iter().map(..).filter(..).collect::<IndexMap<Address, ()>>()`. The leaf is read from the node's
  code; it is not matched here.
* Users are spread over 40 slots by address. The argument selects the slot whose idle users this step leaves out.
* Names are ours. What the five kinds and the map at +0x3c58 hold is open.

## What the match depends on

* A second caller of `IndexMap::extend` for the same map type, here a second collect. `extend` then stays a call until
  link time and `DefaultHasher::write` is inlined into the finished loop. With one caller the hash is reassociated once
  more and `k1 ^ m` becomes `m ^ k1`: 38 bytes differ.
* hashbrown's `inline-more` feature, and `Hash` for the address without a length prefix.
* Codegen units 7, 8 and 9 give this body; 6, 10 and 16 place the small functions of this harness differently.

## Limits

Unwind data is not compared. The state before +0x3c58 and the rest of the row are filler.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-due-users-collect/check.py
python3 -B research/work-items/RE-001-i3914-due-users-collect/check.py --rebuild work/du
python3 -B -m unittest research/work-items/RE-001-i3914-due-users-collect/test_packet.py
```
