# split_off of the withdrawal queue of the staking state

- Component: staking; dependencies: none. Issues: #3928.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a0a6c7e434`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,799 bytes, 1,705 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3cec4e0` | 1,799 | main | `L1Map::split_off over the withdrawal queue (time to list of withdrawals), called by the queue drain` |

Builds: `main` is `harness/Cargo.toml`, 16 units, flags `['--cfg=w']`.

`0x3cec4e0` cuts the withdrawal queue at a time: rows whose time is below the argument stay, the others are returned. Its only caller is the queue drain
`0x3c3b790`. It is the generic `L1Map::split_off` for a 12-byte time and a list of 32-byte withdrawals (rows of 40 bytes). A ring is cut with `partition_point` and
`VecDeque::split_off`, a tree with `BTreeMap::split_off`. Then each half that is a tree of fewer than 32 rows becomes a ring, first the part that stays, then the part
that is returned. The same generic over 40-byte history rows is in [RE-009-node115-abci-history-split-off](../RE-009-node115-abci-history-split-off/).

**What made it match.** The key is compared as a signed word and two unsigned words. With a flat struct of these three fields the length and the calls differ: the search over
one slice (`0x3d5c5d0`) is then inlined into `VecDeque::partition_point`, which stays a call. With `chrono`'s nesting (date-time of a date and a time of day) and two newtypes
around it, the search has 71 LLVM instructions before the link instead of 69. ThinLTO imports a callee of an imported function only up to 70, so the search stays a call and
`VecDeque::partition_point` is inlined, as in the node.

**Build devices.** 16 units. `--cfg=w` adds a method on another `L1Map` type whose statements give the unit of `L1Map` weight, so that rustc does not merge small library units into
it. Type and function names are descriptive.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 8 equal body; 2 not compiled by this harness; 1 different body; 1 same length; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Owned, ` | `0x3536100` | alloc (rustc 1.95.0) BTreeMap::split_off, 12-byte key of one signed and two unsi (RE-002-node115-foundation-btree-rows) | different body: 3175 bytes built, 2407 in the node |
| `<alloc::collections::btree::map::IntoIter<node115_withdrawal_queue_split_off::Time, alloc:` | `0x390ae50` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 769 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-withdrawal-queue-split-off/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-withdrawal-queue-split-off/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
