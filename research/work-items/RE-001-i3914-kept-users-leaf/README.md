# RE-001 #3914 · Leaf of the kept-user collect: 0x24e5f90

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Question: which users does the parallel collect 0x2a8ccc0 keep? Its bridge helper 0x29f97e0 calls this body at 0x29f988e,
the only direct call to it.

## Result

| FDE | Bytes | Raw equal | Outside 9 fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x24e5f90,0x24e61af) | 543 | 512 | 507/507 | matched |

It is `consume_iter` of rayon 1.10.0's `FilterMapFolder` over `ListVecFolder`, for the keys of an
`IndexMap<20-byte user, 64-byte value>`. [harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow
checks, ThinLTO, 8 codegen units, no registry dependency. The allocator and the manifests of the vendored crates are those
of [RE-001-i3914-due-users-collect](../RE-001-i3914-due-users-collect/README.md).

[check.py](check.py) compares the complete FDE, resolves every field, requires one name per place and one place per name,
and that changing one unmasked byte fails. [test_packet.py](test_packet.py) repeats this on the committed body.
[offline.log](offline.log) has two builds with empty cargo homes and equal output.

**No callee is credited.** All three compiled callees differ from the functions the node reaches: 0x2c32960 (2,269 B) is a
stand-in here, 0x4716880 is `IndexMap::get` in another form, and 0x43bc600 (`RawVec::grow_one`) is split differently.

## Observations

* Entries are 96 bytes, the user is at +0x48. A user is pushed when one of these holds, tested in this order:
  1. its bytes 12..20 as a little-endian u64, modulo 40, differ from the u64 argument;
  2. one of five calls of 0x2c32960, with kinds 0 to 4 and the user, returns something;
  3. the `IndexMap` at state+0x3c58 has the user.
* So the collect leaves out only the users of one of 40 slots for which nothing is found.
* The state and the u64 are reached through two references, a closure that captures another closure.

## Inferences

* The source is `rows.par_keys().filter_map(|user| if keep(user) { Some(..) } else { None }).collect()`.
* Names are ours. What the five kinds, the map at +0x3c58 and the 64-byte value hold is open.

## What the match depends on

* `-import-instr-limit=50`. With LLVM's default of 100, `consume_iter` (72 IR instructions) is imported into the unit of its
  caller, its closure gets a second possible user and stays a call (297 B). Values other than 50 and 100 were not tried here.
* The five tests written out with `||`. As a loop over the kinds the body has other sizes.
* The element type in its own crate that also pushes to such a `Vec`: `grow_one` is then called through the GOT, one byte
  longer than a direct call.
* `state.known.get(&{ *user })`: the map's address is taken before the user is copied.
* 8 codegen units; 7 and 12 give 545 B with this source.

## Limits

Unwind data is not compared. The state before +0x3c58 and the values of the table are filler.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-kept-users-leaf/check.py
python3 -B research/work-items/RE-001-i3914-kept-users-leaf/check.py --rebuild work/kl
python3 -B -m unittest research/work-items/RE-001-i3914-kept-users-leaf/test_packet.py
```
