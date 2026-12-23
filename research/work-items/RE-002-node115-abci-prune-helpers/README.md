# Rayon bridge helpers that collect the keys of empty rows (0x5b34860, 0x5b38120, 0x5b39ef0, 0x5b3b930)

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `ccf81fd681`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (3,916 bytes, 3,700 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5b34860` | 978 | main-u6 | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<([u8; 20], node115_abci_prune_helpers::Account)>, rayon::iter::ma` |
| `0x5b38120` | 980 | main-u6 | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<(&[u8; 20], &node115_abci_prune_helpers::Account)>, rayon::iter::f` |
| `0x5b39ef0` | 980 | main-u6 | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<(&[u8; 20], &node115_abci_prune_helpers::Account)>, rayon::iter::f` |
| `0x5b3b930` | 978 | main-u6 | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<([u8; 20], node115_abci_prune_helpers::Account)>, rayon::iter::ma` |

Builds: `main-u6` is `harness/Cargo.toml`, 6 units.

The harness collects the 20-byte keys of the rows whose two tables are both empty, over a compact table (`VecDeque<(key, row)>`,
112-byte rows) and over a tree table (`BTreeMap<key, row>`), once into a `Vec` and once into a `BTreeSet`.

- 0x5b38120 and 0x5b39ef0 (980 bytes each) are `bridge_producer_consumer::helper` for the tree form: `BTreeMap::par_iter` drains a
  `Vec` of (key, row) reference pairs (16-byte items, panic location rayon/src/vec.rs:221:35), the filter reads the words at +0x38 and
  +0x50 of the row, and a key is pushed when both are zero. They call their own `in_worker` (0x59eded0, 0x59ee150).
- 0x5b34860 and 0x5b3b930 (978 bytes each) are the same helper over a slice of 112-byte rows (rayon/src/slice/mod.rs:843:40): key at
  +0, row at +0x18, the same two words at +0x50 and +0x68. They call `in_worker` 0x59eed20 and 0x59ee850. The chain joins that call them
  are in RE-002-node115-rayon-deque-chain.
- All four contain `ListVecFolder::complete` and the reduce step of two `LinkedList<Vec<key>>`, and call `RawVec::grow_one` 0x43bc600 and,
  on the unwind path, `LinkedList::drop` 0x567a550.
- Observed: offsets, strides, call targets and panic locations. Inferred: that the two words are table lengths (they are compared with
  zero only), and the names. The 88-byte row type is a stand-in.
- What decided the match is how rustc splits the crate into codegen units. In the node, `rayon_core::job`, `rayon_core::registry`,
  `alloc::collections::linked_list` and `alloc::raw_vec` are not in the unit of the helpers: `in_worker` stays a call, `complete` is
  inlined before `LinkedList::push_back` is, and `RawVec::drop` is still a call when dead stores are removed (that is why the slice
  form does not store the split count on entry and the tree form does).
- Build devices: 6 codegen units; filler functions that only add weight to those four modules (`extra`, `drop_list`, `hold_vec`, and
  `weight` in the second crate `base`); `RawVec::grow_one` for the key type is instantiated in `base`; `#[inline(never)]` on the entry points.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 10 equal body; 2 not compiled by this harness; 1 static or table; 1 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x43bc600` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17ha (RE-002-node115-vecdeque-growth-link) | different body: 38 bytes built, 100 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rayon/src/slice/mod.rs`, `rayon/src/vec.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-abci-prune-helpers/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-abci-prune-helpers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
