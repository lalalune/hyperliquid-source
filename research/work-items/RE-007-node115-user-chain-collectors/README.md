# keys of the listed rows of a small-or-large map (two copies)

- Component: dex-registry; dependencies: none. Issues: #3920, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `8e3b69128a`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,626 bytes, 1,577 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x22b2120` | 813 | main-u3 | `Vec<u64> of the keys of an L1Map<u64, 176-byte row> whose row word at +0x48 is not zero (0x22b2120)` |
| `0x5aca0f0` | 813 | main-u3 | `Vec<u64> of the keys of an L1Map<u64, 176-byte row> whose row word at +0x48 is not zero (0x5aca0f0)` |

Builds: `main-u3` is `harness/Cargo.toml`, 3 units.

`0x22b2120` and `0x5aca0f0` (813 bytes each) are two copies of one collector: they walk an L1Map (a sorted ring while small, a B-tree when large),
keep the rows whose word at +0x48 of the value is not zero, and collect the `u64` keys into a `Vec`.

Observed in the node: a ring row has 184 bytes (`lea rcx, [rax + 0xb8]`), so an 8-byte key and a 176-byte value; the ring paths test `[row + 0x50]`, the tree
paths test `[value + 0x48]`; the first allocation holds four keys; the tree path calls `BTreeMap` `Iter::next` (`0x238aaf0`, `0x51380a0`). The code
differs from the matched collector `0x3d71740` only in the row size, the offset and the direction of the test.

Inferred: the row is a stand-in of 22 words, and the test is written as `word != 0`; the real field can also be a length or an option. The map type is
an independent model. The older packet RE-007-i3916-dex-registry-l1map-filter-keys had registered both ranges as unequal candidates.

Build device: 3 codegen units. The other collectors in the harness only take part in the partition into units; they are not matched here.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 3 equal body; 2 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::Iter<u64, [u64; 22]> as core::iter::traits::iterator::Ite` | `0x238aaf0` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 519 bytes built, 551 in the node |
| `<alloc::collections::btree::map::Iter<u64, [u64; 22]> as core::iter::traits::iterator::Ite` | `0x51380a0` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 519 bytes built, 551 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-user-chain-collectors/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-user-chain-collectors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
