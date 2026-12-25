# RE-002 #11390: alloc `bulk_push` at 0x3593650, rebuilt from the Rust 1.95.0 sysroot

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The binary is read as data and never executed. Nothing of the harness is executed either.

## Result

| #115 function | bytes | relocations | bytes outside relocations | status |
|---|---:|---:|---:|---|
| 0x3593650..0x3593fac `NodeRef::bulk_push` over `DedupSortedIter` | 2,396 | 25 | 2,296, all equal | registered by this packet |
| 0x38ffff0..0x3900105 `BTreeMap::bulk_build_from_sorted_iter`, its only direct caller | 277 | 5 | 257, all equal | support; registered by `RE-002-node115-alloc-p03-drop-layouts` |
| 0x4363500..0x4363679 `insert_tail`, the ordering of the same key | 377 | 2 | 369, all equal | support; registered as window `node115-p07drop-4363500` |

All three come from one build of `harness/`: `BTreeSet<Key>::from_iter`, where

```rust
#[derive(PartialEq, Eq, PartialOrd, Ord)] pub enum Kind { Plain, Numbered(u64) }
#[derive(PartialEq, Eq, PartialOrd, Ord)] pub struct Word(pub i64);
#[derive(PartialEq, Eq, PartialOrd, Ord)] pub struct Key { pub who: [u8; 20], pub kind: Kind, pub word: Word }
```

0x3593650 was not covered by any window. `RE-002-node115-sysroot-residual-census` lists it as `undetermined`
(`residual-verdicts.json`, round 6, family `bt_bulk_push`).

## Observations (from #115)

- 0x3593650 allocates nodes of 0x220 and 0x280 bytes and keeps the key count at +0x21a: leaves of eleven 48-byte keys
  with a zero-sized value, and internal nodes with twelve edges.
- It takes `(root, iterator, length)` and copies 0x50 bytes of iterator: a 32-byte `vec::IntoIter` and one kept-back
  48-byte slot. The slot's first word is 3 for "nothing kept back" and 2 for "kept back: no key"; a key has 0 or 1 there.
- Two keys are equal when the first words are equal, the 20 bytes at +0x18 are equal, the word at +0x08 is equal if the
  first word is not 0, and the word at +0x10 is equal. The word at +0x10 is tested last (0x3593942).
- The only `call rel32` to 0x3593650 in `.text` is at 0x39000a8, inside 0x38ffff0. No `jmp rel32` reaches it and the
  file holds no 8-byte copy of its address.

## Inferences

- The body is alloc's `bulk_push` for the set form (`SetValZST` values, the iterator of `BTreeSet::from_sorted_iter`).
  The map form with `()` values builds a different body for every key tried (2,284 to 2,300 bytes).
- `Key`, `Kind`, `Word`, `who`, `kind` and `word` are this packet's names for a layout-equivalent representative.
  #115 names none of them.
- `RE-001-i3917-bridge-selection-sets` reads the same call chain as a set of
  `Deficit { user: [u8; 20], asset: Option<u64>, amount: i64 }` and binds 0x4363500 to it by address. The window
  `node115-p07drop-4363500` labels 0x4363500 as a derived order over a 20-byte array, a two-variant enum `{ A, B(u64) }`
  and an `i64`; this harness's `insert_tail` equals it too. Equality separates the declarations. Scratch builds of
  this harness with other declarations of the same 48 bytes gave:

  | `kind` | `word` | built `bulk_push` |
  |---|---|---|
  | `Option<u64>` | `i64` | 2,364 bytes, tests the word at +0x10 first |
  | derived two-variant enum | `i64` | 2,385 bytes, tests the word at +0x10 first |
  | `Option<u64>` | derived newtype | 2,385 bytes |
  | derived two-variant enum | derived newtype | 2,396 bytes, equal to #115 |

  The scratch builds are not part of the packet. Whether #115's source has an enum and a newtype there, or something
  else that compiles to the same code, is not established.

## Method

- `harness/` is a two-crate workspace: the library takes the address of `BTreeSet<Key>::from_iter::<Vec<Key>>` and
  the program links it with `tikv-jemallocator` (vendored paths, no registry). Profile: opt-level 3, overflow checks,
  thin LTO, 16 codegen units for the library.
- Build: `cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu` with
  `RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"`. The bodies are taken from the program's post-LTO objects.
- With 3 or fewer codegen units `bulk_push` is folded into the bulk build and has no body of its own (measured with
  an earlier key); with 4 to 32 it has one. These settings reproduce the code; they are not shown to be the settings
  #115 was built with.
- `verify.py` masks the 4 bytes of each relocation and requires every other byte equal. It resolves each relocated
  field in #115: a filled slot, an imported symbol's slot or stub, a function start, or a constant. A symbol must mean
  one #115 place and a place one symbol. The 7 constants `bulk_push` refers to (3 panic texts, 4 source locations with
  their file-name text) must equal #115's bytes.

## Not compared

- Exception tables and unwind records.
- The bodies of the functions called (jemalloc, `handle_alloc_error`, `panic`, `unwrap_failed`).
- The other functions of this build. `from_iter` builds 319 bytes here; `RE-001-i3917` matches #115's 300-byte
  0x451e9b0 from its own harness with the real 136-byte iterator.

## Reproduce

```sh
python3 research/work-items/RE-002-i11390-btree-set-bulk-push-3593650-115/verify.py            # committed bodies
python3 research/work-items/RE-002-i11390-btree-set-bulk-push-3593650-115/verify.py --rebuild  # builds first
python3 -m unittest tests.test_btree_set_bulk_push_3593650_115
```

`offline.log` holds the output of all three.
