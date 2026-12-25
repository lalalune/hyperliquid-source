# Timeouts of selected validators and the lowest certified round

- Component: consensus; dependencies: none. Issues: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d8dea0c282`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,614 bytes, 1,492 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2351d60` | 1,003 | main-u16 | `Consensus: timeouts whose signer is in a set, collected from an owned ordered map (0x2351d60)` |
| `0x294acb0` | 611 | main-u16 | `Consensus: lowest certified round over rows with a block or its hash (0x294acb0)` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

### What the functions do

* 0x2351d60 (1,003 bytes, called from 0x2e112f0, which acts on the timeouts of a round): consumes an ordered map of timeouts (ring rows of 248 bytes: a 20-byte key and a 224-byte value) and collects the values whose signer, the 20 bytes at +0x80 of the value, is in a `BTreeSet<[u8; 20]>`. It calls the search 0x294bd80 once for the first hit and once per later hit.
* 0x294acb0 (611 bytes, called from 0x2e098e0): the lowest `u64` over a slice of 432-byte rows, starting from the value in the second argument. A row carries its block at +0x18, or only the 32-byte hash at +0x190 when the word at +0x18 is `i64::MIN`; the hash is then looked up in an ordered map (ring rows of 408 bytes, block at +0x20) and a row without a hit is skipped. The block is 376 bytes. The word at +0x18 of the block selects one certificate at +0x20 (tag `i64::MIN + 1`) or two at +0x18 and +0xa8, the second optional (same tag when absent). The value is the word at +0x30 of the only, the second or, without a second, the first certificate.

### Observed and inferred

Observed: sizes, offsets, strides, tags, call targets and the order of the tests. Inferred: all names, that the 224-byte value is a timeout, that the word at +0x30 is a round, and the types of the fields that neither body reads (they are padding here). The first field of the 224-byte value has the size, niche and release code of an ordered map with 96-byte ring rows.

### What the source shape shows

* 0x294acb0 needs the nested patterns `Two(first, None)` and `Two(_, Some(second))`; `second.as_ref().unwrap_or(first)` gives the same instructions in another order of the two selects (608 bytes).
* 0x2351d60 is `into_iter().map(|(_, value)| value).filter(..).collect()`; an iterator type of its own for the values gives 924 bytes.

### Build devices

16 codegen units; `#[inline(never)]` on the compared entry points and on `L1Map::entry`; `u_votes` and `u_rows`, two extra users of the owning iterators, which keep the tree iterator steps separate functions; `lowest_round_below`, a second caller of the fold; stand-in types. `base/src/l1_map.rs` comes from RE-008-node115-consensus-row-collects with two owning iterators added. None of this is a claim about the node.

### Open

The search 0x294bd80 (782 bytes) is compiled by this harness too, but is not equal and not registered: the build inlines the tree iterator step 0x2448aa0 of the released value (1,353 bytes).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 15 referenced symbols: 5 equal body; 4 different body; 2 not compiled by this harness; 2 import; 1 same length; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<node115_consensus_timeout_rows::rows::Timeout>>` | `0x22fcb30` | Ring with 96-byte entries: 3Vec via (RE-001-i3929-ring96-owner-layers) | different body: 1017 bytes built, 422 in the node |
| `core::ptr::drop_in_place::<node115_consensus_timeout_rows::rows::Timeout>` | `0x2313be0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-peer-relocations) | same length, 121 fixed bytes differ |
| `core::ptr::drop_in_place::<[([u8; 20], node115_consensus_timeout_rows::rows::Timeout)]>` | `0x24acd80` | Server map release of a slice of 248-byte entries (RE-008-node115-server-votes) | different body: 937 bytes built, 311 in the node |
| `<core::iter::adapters::map::Map<base::l1_map::IntoIter<[u8; 20], node115_consensus_timeout` | `0x294bd80` | nothing | different body: 1353 bytes built, 782 in the node |
| `<alloc::collections::btree::map::IntoIter<[u8; 20], node115_consensus_timeout_rows::rows::` | `0x2480500` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-folds-link) | different body: 969 bytes built, 985 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-timeout-rows/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-consensus-timeout-rows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
