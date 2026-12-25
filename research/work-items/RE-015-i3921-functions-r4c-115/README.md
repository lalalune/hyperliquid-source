# RE-015 #3921: four row collectors of info replies, and two open functions

- Component: info-api. Issue: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** Four complete functions of the node equal functions that rustc 1.95.0 emits for the independently written harness of this packet.
Two more were tried and are **not** matched.

| Node function | End | Bytes | Raw equal | Result |
|---|---|---:|---:|---|
| 0x26994a0 | 0x269974b | 683 | 679 | match |
| 0x235ed60 | 0x235f179 | 1049 | 1009 | match |
| 0x23703e0 | 0x2370870 | 1168 | 1106 | match |
| 0x2343d20 | 0x23441de | 1214 | 1144 | match |
| 0x2360db0 | 0x23614a0 | 1776 | - | open, built 1606 bytes, instruction similarity 0.798 |
| 0x2c80a40 | 0x2c80fb9 | 1401 | - | open, built 1268 bytes, 0.464 |

A match means: equal length, equal bytes outside the relocation fields, every named symbol bound to one node address, equal unwind program and
exception table. "Raw equal" counts bytes that are equal without placing the relocations. With every field placed at its bound address (through the
same GOT slot where the node uses one) the four bodies are byte-equal to the node; the bindings were read from the node, so that adds no independent evidence.
All six addresses had no registered window at 6d7c1aee5a (134,125 windows).

## Observations

- 0x23703e0 is called by 0x2a55b20 (twice), 0x2b80e80 and 0x2c75620. It walks 0xb8-byte rows behind 20-byte keys, keeps those whose address at +0xa0 equals the argument and
  whose byte at +0xb4 is zero, and collects the string at +0x20 with the key.
- 0x235ed60 is called only by 0x2a3b6a0 (twice). It walks rows behind 32-byte keys, looks the argument up in the map of each row and collects 0x30-byte rows: key, word, byte.
- 0x2343d20 is called only by 0x2cfd240 (at 0x2cfd289). It divides two integers by an entry of the table of 256 powers of ten at 0x7cab68, selected by the byte at +0x49 of a
  0x158-byte row. Its failed `unwrap` has the location `l1/src/spot_meta.rs:119:33`.
- 0x26994a0 is called only by 0x2360db0 (0x2360ef3, 0x2361223). It looks up two nested maps with a zero-size key and collects 20-byte keys into an ordered set through 0x22bdb00.
- 0x2360db0 is called only by 0x2666fe0; 0x2c80a40 only by 0x2371da0 (twice).

## Source shape that decides the bytes (inference)

- 0x26994a0: the set is made in a `let` and then wrapped, `let users = ..collect(); Some(users)`. All other spellings (`.map(..)`, `?` with a direct `Some(..)`, `if let`, `match`, a method on the
  tally) gave 698 bytes, with one merged store of the `Option` tag; the node stores 0 on one path and 1 after the call.
- 0x2343d20: the four fields of a day are read together before the token is looked up, and the wei conversion is not `#[inline]`. Otherwise the integers are loaded into vector registers.
- 0x23703e0, 0x235ed60: plain `iter().filter_map(..).collect()` over the ring-or-tree map.

## How the harness reaches the node's code

These are devices of the build, not claims about the node's crates:

- `-Cllvm-args=-import-instr-limit=60` is a compiler option outside the established build settings. It keeps the tree step out of line in this small program, as it is in the node.
  RE-015-i3921-user-row-collectors-115 and RE-015-i3921-functions-r3c-115 use it for the same purpose. For 0x23703e0 and 0x235ed60 the same build without it, or with 90, gives 1707 and 1942 bytes
  and no match. It is no evidence about the node's own flags.
- The codegen-unit count (6, 7, 7) and the modules `b1` to `b7` were searched until the code was equal. The modules are no node code. They decide which generic functions share a unit, and so
  whether the closure is inlined before thin LTO. The result is sensitive: the first build matches at 6 units and not at 5 or 7, the second at 7 and not at 6 or 8.
- `b5` grows vectors of other alignments, so the shared growth function keeps its general arguments. `b6` (from RE-012-i3921-row-collectors-234e4a0) and `b7` allocate vectors of other alignments; with
  them the result of `malloc` and the dangling pointer of 0x2343d20 are joined as pointers, as in the node.
- `states::proposal`, `states::passed`, `interest::active_days` and the second callers in `far` only change inlining.

## Relocation destinations

The bindings in `cases.json` were read from the matched fields and then compared with the labels of the windows registered at those addresses. `records.json` (`referents`) states for each how far
its identity is shown. Equal bodies: 0x24c53b0, 0x1d65820, 0x230d290, 0x238fbd0, 0x1680c10, 0x141e264. Not shown by an equal body here:

- 0x231e050 (vector growth; 127 bytes built, 142 in the node), 0x22bdb00 (set from iterator; 424 and 1177), 0x2390bf0 and 0x238d950 (tree steps; 511 and 543, 522 and 554).
- `_rjem_malloc`, `_rjem_sdallocx` and `_Unwind_Resume` are not compiled as Rust by the harness; `memcpy` is an import.

The powers table is compared by content (2048 equal bytes). The panic location is not: it is `maps/src/lib.rs` in the harness and `l1/src/spot_meta.rs:119:33` in the node; both are recorded.

## Ownership

- 0x23703e0 is a shared method: one caller belongs to info-api, one (0x2c75620) to the exchange, one is unregistered. The mapped inventory lists it as info-api by a cited source.
- 0x2343d20 is reached only from 0x2cfd240, which is registered under foundation. Foundation may be the better owner. The shard proposes info-api for both, after the inventory.

## Open functions

- 0x2360db0 (`near.py` builds it): 34 differing runs, from 48 in r3c. The growth step sits outside the loop in the node and inside it in the build, and the node inlines the drop of the voter set
  in its cleanup code (the loop over 0x2447f90). Subsets of `b1` to `b7` at 4 to 9 units, inlining limits 60, 80, 100 and 150, another action variant and a second user of the voter set gave nothing better.
  Untried: the real variants of the action, and a voter set whose drop is used once in the unit.
- 0x2c80a40: the harness of RE-015-i3921-functions-r3d-115 was built at 2, 3, 4, 5, 6, 8 and 16 units, with and without the limit of 60. Lengths 1144 to 1360, best similarity 0.464 (1268 bytes, 56 runs,
  3 or 4 units). That harness is not repeated here. The second full copy of the 0xa0-byte capture is still missing. Untried: the modules `b1` to `b7` in that harness.

## Unknowns

- The real names and the crates that own the row types. All type, field and function names in the harness are guesses.
- Which unit layout the node's build had. Only the resulting code is compared.

## Files

`verify.py` replays the records (`--rebuild`, `--write`, `--controls`), `offline.log` is its real output with that of `near.py`, `registry-shard.json` proposes four windows. `verify.py` and `near.py` come from
RE-015-i3921-functions-r3c-115; `verify.py` is unchanged. `HLM_TARGET` moves the build folder; a full build needs about 1.7 GB there, mostly the C allocator.
