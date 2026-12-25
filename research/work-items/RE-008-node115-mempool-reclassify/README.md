# Mempool step that sorts out transactions a proposer may no longer include (0x2e1f9b0 with collect, filter and check)

- Component: consensus; dependencies: none. Issues: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `8e2f940238`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (3,415 bytes, 3,291 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x23669d0` | 1,095 | collect | `<Vec<(Hash, Reason)> as SpecFromIterNested<_, FilterMap<L1Map iter, F>>>::from_iter, 104-byte rows` |
| `0x2dd4310` | 541 | collect | `mempool: filter closure, used committed nonce or broadcaster policy gives the rejection reason` |
| `0x2e1f9b0` | 1,143 | step | `mempool: move rejected batches from the proposable to the unproposable map` |
| `0x57bbfd0` | 636 | collect | `mempool: broadcaster policy check of one signed batch` |

Builds: `collect` is `harness/Cargo.toml`, 8 units, flags `['--cfg=f0', '--cfg=f2', '--cfg=wv']`; `step` is `harness/Cargo.toml`, 16 units, flags `['--cfg=f1', '--cfg=f2', '--cfg=f3']`.

**What the functions do.** After a commit has consumed broadcaster nonces, the mempool sorts out the transactions that a proposer may no longer
include. This packet has the whole step in four functions.

- 0x2e1f9b0 `fn(&mut mempool)`, called with state+0xb8 from 0x2e098e0 and 0x2e157c0 (the commit). It walks the first map (+0x1c8, 120-byte rows:
  hash, 16 bytes with the arrival time, 72-byte batch), collects `(hash, reason)` for every rejected row, removes each of them from the first map
  (0x2dcc970) and puts its batch into the second map (+0x1e8) if the hash is not there yet (0x2db2090, 0x2424a20). Then it calls 0x2e210f0, which
  keeps only the batches of the second map that a pending block carries.
- 0x23669d0 is the `Vec` collect of those pairs, 104 bytes each. The iterator is the ring or the tree of the map (tag 2 or 0/1), the filter is called.
- 0x2dd4310 is the filter with the check inlined: if the committed-nonce map (+0x70: key user and nonce, value hash) has the batch's user and
  nonce, the reason is 0x27 with both hashes, else 0x57bbfd0 decides with the policy at +0x248.
- 0x57bbfd0 `fn(&policy, &hash, &signed) -> Result<(), Reason>` accepts a batch if the fast path is enabled (byte +0x38 is 0), it is not empty and
  every action (0x168 bytes) has kind 0xdc with the policy's word (+0x30) at +0x38; or if the user is in the first set; or if the user is in the
  second set, the batch is not empty and every action has kind 0xdc, 0xdd or 0xc2 with byte 2. Otherwise the reason is 0x26 with user and hash.
  46 (0x2e) is the tag of success. RE-008-i3926-pair23-A-mempool compared this body before and has emulated vectors for it; its layout witness is
  the base of `admission::Policy::check`, and it had no window.

**Observed**: offsets, sizes, constants, order, call targets. **Inferred**: all names. `proposable_txs` and `unproposable_txs` are the node's own names
for the sizes of the two maps (RE-008-i3926-mempool-size-record); `reclassify` is ours. Payloads that the code does not read are padding.

**What the source shape shows.**
- The map's own `Iter::next` has no `#[inline]` attribute. The collect sits in another codegen unit, so ThinLTO has to import `Iter::next` first; the tree
  iterator that it calls (0x238f540, about 75 IR instructions) is then at the second import level, where the limit is 70 and not 100, and stays a
  call. With `#[inline]` the body is 1,648 bytes in every partition, because the tree iterator is imported and inlined into the loop.
- The hash type is `Clone` but not `Copy`: 0x2e1f9b0 passes the same stack slot to `remove(&hash)` and to `entry(hash)`.
- The loop is `for (hash, _) in rejected` with `Some(Timed { batch, .. })`. The length of the vector is read once before the loop although nothing
  visible uses it; a removed debug check stands for that use here.

**Build devices**: `#[inline(never)]` on the step and on stand-ins for its callers and readers; crate `admission` for the types that the node reaches
through the GOT; `L1Map` in the module of the mempool, because the node has both in one unit; `Owned::drop`, a stand-in for the drop glue of an action;
filler functions and a weight for the unit of `alloc::vec`, which move the partition (found by `hlm search`, they say nothing about the node).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 21 referenced symbols: 11 equal body; 6 different body; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(admission::Hash, admission::Reason)>>` | `0x22fe9a0` | Mempool drop glue for vector of rejected batches (RE-008-node115-mempool-rejected-drops) | different body: 194 bytes built, 184 in the node |
| `core::ptr::drop_in_place::<admission::Batch>` | `0x2dfd4b0` | exact copy of node115-occupied-drop-2438380; every callee and data referent is e (RE-001-node115-exact-copy-registration) | different body: 240 bytes built, 210 in the node |
| `core::ptr::drop_in_place::<(admission::Hash, admission::Reason)>` | `0x22fa420` | Mempool drop glue for rejected batch (RE-008-node115-mempool-rejected-drops) | different body: 103 bytes built, 94 in the node |
| `<node115_mempool_reclassify::entry::Entry<admission::Hash, admission::Batch>>::or_insert` | `0x2424a20` | foundation base/src/l1_map/entry.rs Entry::or_insert<[u64; 4], V72UnwindDrop> (RE-001-i3906-foundation-l1map-entry-wave1) | different body: 532 bytes built, 527 in the node |
| `<node115_mempool_reclassify::pool::Mempool>::retain_carried` | `0x2e210f0` | Mempool retain batches referenced by pending blocks (RE-008-node115-mempool-prune) | different body: 121 bytes built, 1270 in the node |
| `<alloc::vec::Vec<(admission::Hash, admission::Reason)> as alloc::vec::spec_from_iter_neste` | `0x23669d0` | <Vec<(Hash, Reason)> as SpecFromIterNested<_, FilterMap<L1Map iter, F>>>::from_i (RE-008-node115-mempool-reclassify) | different body: 1648 bytes built, 1095 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-mempool-reclassify/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-mempool-reclassify/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
