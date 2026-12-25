# RE-015 #3921: Four profiled read closures of info queries, and one open one

- Component: info-api. Issue: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** Four complete functions of the node equal functions that rustc 1.95.0 emits for the harness of this packet. A fifth was tried and is
**not** matched.

| Node function | End | Bytes | Raw equal | Result |
|---|---|---:|---:|---|
| 0x2a3ceb0 | 0x2a3d9be | 2,830 | 2,606 | equal outside 56 bound fields, unwind program and exception table equal |
| 0x2a3d9c0 | 0x2a3e421 | 2,657 | 2,439 | the same, 55 fields |
| 0x2a40320 | 0x2a40cc0 | 2,464 | 2,257 | the same, 52 fields |
| 0x2a40cc0 | 0x2a41773 | 2,739 | 2,522 | the same, 55 fields |
| 0x2a3f6f0 | 0x2a4031d | 3,117 | - | open: 3,082 bytes built |

"Raw equal" counts the bytes that agree without any masking; every byte that differs lies in a relocation field. `records.json` lists every field
with its symbol and the node address it resolves to. One symbol always resolves to one address.

## Observations

Each function is the closure that the profiled lock runs inside its outer lock scope. The lock part is the one of
RE-012-node115-dex-named-reads; `harness/src/lock.rs` is a copy of that packet's file. The chain is the box at lock+0xb00.

| Function | Captured query | What runs under the guard |
|---|---|---|
| 0x2a3ceb0 | u64, flag byte | u64 against chain+0x240; index map at chain+0x1b0 (hash 0x47172c0, lookup 0x3ed2b10, a one-row map compared in place); then, if the flag is clear, 0x2f173b0(reply, id, chain+0x438, chain+0x90) |
| 0x2a3d9c0 | string, 20-byte user | string length above 100 refused with tag 0x158; 0x2b7c4b0(reply, chain, string, user, -1, true) |
| 0x2a40320 | u64 | u64 against the row count at chain+0xb8 and 0x3c07600(chain+0xd8, id) equal to 0; 0x158-byte row, optional part at +0x80 passed to 0x2f04f70 |
| 0x2a40cc0 | u64 | the same test; ring or tree map at chain+0x6c8 (0x4556410, 0x35bf460); 0x2f0f3b0(reply, id, chain+0x670, chain+0x90) |
| 0x2a3f6f0 | string | string length above 100 refused with tag 0x158; 0x420db30(reply, string, chain+0xd8) gives a 20-byte value; 0x2f175e0(value, chain+0xd8) gives two words |

- Refusals are 0x70-byte values with a u16 tag: 0xf1 (one byte, 0) for a key missing in the map of 0x2a40cc0, 0xfa for a refused u64 of 0x2a40320 and
  0x2a40cc0, 0xfd and 0xff in 0x2a3ceb0, 0x158 for a long string. 0x1a2 marks success. 0x2a40320 and 0x2a3ceb0 release the refusal and answer with an
  empty option.
- 0x2a3ceb0: an id at or above chain+0x240 gives 0xfd, an id present in the map gives 0xff. An absent id gives 0xfd too, but that one is released
  at once by another copy of the release (0x46ec470, not 0x29ec3c0) and the id is returned as present. A refusal of 0x2f173b0 is also released.
- 0x2a40320 has a bounds failure whose location in the node is `l1/src/spot_meta.rs:119:33` (0x64768d8). The harness has its own file and line there;
  both are in `records.json`.

## Source shape that decides the bytes

- The refusal type needs one variant whose release hands its own address to a function that is not inlined. Otherwise LLVM learns that the release keeps no pointer,
  drops the load of the unset payload and folds the presence flag: 0x2a3ceb0 is then 2,827 bytes with 21 differing runs. The node's release 0x46ec470
  does call a function with an inner address (0x46ec7e0).
- 0x2a3ceb0: the state at chain+0x438 is a field beside the one at chain+0x90, not inside it, and its address is taken before the lookup. Otherwise the two
  address computations change places (4 runs), or the frame changes (2,857 bytes, 34 runs).
- 0x2a3ceb0: the reply holds the 0x40-byte optional part first and the optional u64 second. `#[repr(C)]` fixes this by hand.
- 0x2a40cc0: the map type sits in a module of its own and has a second user in its crate. Otherwise the tree search is inlined.

## Inferences

- Names in the harness are descriptive. The meaning of the queries (spot token annotation, lending reserve, outcome name, orders by DEX name and user, limits of an
  outcome deployer) follows labels that other packets give to the callees, plus the one source path above. It is not read from these bodies.
- 0x2a3ceb0 was built as "the id was given out and has no open outcome any more", from the comparisons listed above.

## Unknowns

- The bodies behind the bound addresses are placeholders except where `records.json` says "equal body" under `referents`. Different are the
  chain readers, the sampler, the refusal releases (612 bytes built, 488 and 842 in the node), the releases of the order list, and the index map hash
  (355 built, 371 in the node). The registry has no window for 0x420db30 and 0x2f0f3b0.
- `Error` in the harness has the size, alignment, niche and the tags above from the node. Its other variants are stand-ins.
- `outcomes::other_users`, `outcomes::release`, `Lending::row` and `reads::keep` are build devices: they keep shared functions from being folded
  into one caller. They are no claim about the node. The same holds for crate and module boundaries.

## Open closure

`near.py` rebuilds the harness and prints size, instruction count and differing instruction runs. Its output is in `offline.log`.

0x2a3f6f0: the node stores the captured string again in a stack slot (rsp+0x40), checks its length, and after the calls loads capacity and pointer back from that slot
to free it. The address of `chain+0xd8` is computed before those stores. This is what a function taking the string by value and inlined late would leave if LLVM could not
prove the slot private. Shapes built (bytes; differing runs):

| Shape | Built | Runs |
|---|---:|---:|
| check returning the string, then `map` (kept in the harness) | 3,082 | 80 |
| check returning the string, then `?` | 2,390 | 49, a 371-byte part stays a function |
| length test in the closure, then `?` | 3,194 | 80 |
| length test in the closure, then `map` | 3,041 | 93 |
| by-value function of the other crate, `map` | 3,012 | 81 |
| by-value function of the other crate, `?` | 2,481 | 50, the function is not inlined |
| the same with `map` and the string's address given away after the calls (`black_box`, probe only) | 3,090 | 75 |

The last one reproduces the node's stores of the string and the reload of its parts, but leaves an address computation that the node does not have. What makes the slot
shared in the node is unknown.

## Reproduce

```
HLM_TARGET=<folder> python3 -B research/work-items/RE-015-i3921-profiled-reads-r2b-115/verify.py --rebuild --controls
HLM_TARGET=<folder> python3 -B research/work-items/RE-015-i3921-profiled-reads-r2b-115/near.py
python3 -B research/work-items/RE-015-i3921-profiled-reads-r2b-115/verify.py
```

The first compiles the harness offline with rustc 1.95.0 and compares it with the node: length, every byte outside relocation fields, every symbol's address,
constants, unwind program and exception table. Its controls change an opcode, a field, a binding, the exception table, the unwind program, a constant, a jump table, a referent
or the length and must be rejected. The third replays the stored bodies without a compiler. `registry-shard.json` holds the four proposed registry entries.
