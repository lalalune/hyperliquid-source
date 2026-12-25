# Retain over the map of timed user records (0x4de2150)

- Component: consensus; dependencies: none. Issues: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d8dea0c282`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,030 bytes, 998 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4de2150` | 1,030 | main | `L1Map<u64, 48-byte record with an L1Map of users and a time>::retain, tree demotion below 32 rows` |

Builds: `main` is `harness/Cargo.toml`, 5 units.

## What the function does

`0x4de2150` keeps the rows of an `L1Map<u64, Record>` for which a predicate holds. The map is a ring (`VecDeque`) of rows, or a `BTreeMap` in the
niche of the ring's capacity. Observed:

* Ring: `VecDeque::retain_mut` (`0x57f1d60`), which calls the predicate `0x57d4af0` for each 56-byte row.
* Tree: the five words of the predicate's environment are copied, then `ExtractIf::next` (`0x514ef40`) yields the rejected rows and each is
  dropped: a ring of 32-byte rows is freed, a tree is walked with `0x51df460`.
* Both arms then test the length. A tree with fewer than 32 rows is collected into a ring (`0x5b8b000`) and dropped (`0x524f190`).

The value has 48 bytes: an `L1Map` with 32-byte rows at +0, a 12-byte time at +0x20 and a `u32` at +0x2c. The recorder at `0x5a718e0` writes
exactly these fields into the map at +0x108 of its owner. The one caller of this function, `0x5a722f0`, reads the current time and
passes the same map with five references: the time, its second argument, and the owner's fields at +0x188, +0x148 and +0x168.

`harness/src/l1_map.rs` states the retain: `retain_mut` or `retain`, then the demotion, written once per arm. `[u8; 20]` with a 12-byte time is
one row type that fits 32 bytes. The predicate in `harness/src/rounds.rs` is a stand-in: only its environment is compared here.

## Build devices

* The profile leaves the unit count of the dependencies at its default. The harness crate has 5 units.
* `harness/src/partition.rs`: two methods without effect (2,500 `black_box` statements each) give weight to the units of the map and of the
  value. The unit of `BTreeMap` is then merged with other small ones, and the drop of the tree iterator is inlined into the drop of the
  tree. That makes the latter 1,065 bytes, as `0x524f190` in the node, so it stays a call. In other partitions it has 96 bytes and
  is inlined here (1,124 to 1,816 bytes).
* `harness/src/users.rs`: second users of the drop of the map and of both tree iterators.

They were found with `hlm search` and say nothing about the node's own calls.

## Ownership

Registered as `consensus`: the only caller `0x5a722f0`, the recorder `0x5a718e0` and the ring arm `0x57f1d60` are registered as consensus, and the
consensus inventory (`RE-008-node115-consensus-owned-inventory`) counts this function. An older bridge inventory listed it only as a residual.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 3 different body; 2 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::vec_deque::VecDeque<(u64, node115_bridge_round_retain::rounds::Round)` | `0x57f1d60` | VecDeque<(u64, row with an L1Map and a time)>::retain_mut calling an out-of-line (RE-001-i3917-bridge-retain-predicates) | different body: 1548 bytes built, 692 in the node |
| `<alloc::vec::Vec<(u64, node115_bridge_round_retain::rounds::Round)> as alloc::vec::spec_fr` | `0x5b8b000` | alloc (rustc-1.95.0-sysroot) from_iter for a probe row layout [stand-in types; c (RE-001-node115-alt-l1map-rows) | different body: 1538 bytes built, 596 in the node |
| `<alloc::collections::btree::map::ExtractIf<u64, node115_bridge_round_retain::rounds::Round` | `0x514ef40` | bound to symbol /^_RNvXsU_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB (RE-011-node115-bridge-round-retain) | different body: 538 bytes built, 6032 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-bridge-round-retain/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-bridge-round-retain/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
