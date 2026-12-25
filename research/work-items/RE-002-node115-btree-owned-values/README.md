# RE-002 node #115: B-tree code for values that own heap data

Issue #3929. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** 25 key and value layouts, compiled with Rust 1.95.0, emit 27 functions that equal 36 complete `.eh_frame`
FDEs (89,397 bytes). Every byte outside a relocation field and every exception table is equal. The bodies are
relocation-qualified: the 1,243 operand fields are resolved, not placed. All 36 are code of Rust's `alloc` library.

| Family | Windows | Bytes |
| --- | ---: | ---: |
| `Handle::insert_recursing` | 10 | 45,196 |
| `NodeRef::bulk_push` | 15 | 37,911 |
| `Handle::remove_leaf_kv` | 2 | 1,793 |
| `VacantEntry::insert_entry` | 2 | 965 |
| `BTreeMap::remove` (inlined into the probe wrapper `remove::tree_remove`) | 1 | 340 |
| `DedupSortedIter::next` | 3 | 1,587 |
| `from_iter` (`BTreeMap` from a `VecDeque` iterator; `Vec` from a `btree_map::IntoIter`) | 3 | 1,605 |

Added 2026-12-23 (issue #11390): `removals()` also compiles `u64 => Three<Option<u64>, Words<5>, NamedRows<10>>`, the
layout that `inserts()` already had for `0x1c85030`. With removal and sorted construction in the same crate, two more
FDEs are equal with every operand resolved: `NodeRef::bulk_push` at `0x1cffab0` (1,674 B, `default` build only; the
`limit70` form is 1,846 B) and `BTreeMap::from_iter::<vec_deque::IntoIter<_>>` at `0x23a13b0` (477 B, both builds).
`0x23a13b0` was already registered by RE-008-node115-deploy-action-content (`node115-deploy-action-content-23a13b0`,
also `rust-alloc`) when this record landed, so this packet keeps it as a second reproduction and adds no registry
row for it; only `0x1cffab0` (1,674 B) is new in the registry. The
node calls `DedupSortedIter::next` (`0x266bd90`) and `bulk_steal_left` (`0x1cc03c0`) from `0x1cffab0` out of
line; the probe does the same only with the removal company. Its value is 88 bytes with an `Option<u64>` first: the
node tests the first dword of the pending pair's value against 2 for the end of the iterator. The value's destructor
`0x1c575b0` and the `Peekable` destructor `0x1c5dbf0` are registered by RE-002-node115-rust-core-p02-state-drops
with other stand-ins of the same layout; their bodies are not compared here. The owner table gives `0x1cffab0` to
`sysroot:alloc` and the single caller of `0x23a13b0` to `foundation`. The 34 earlier records are unchanged; only
their registry pointers and source offsets moved.

Added 2026-12-19 (issue #11390): the scan now also reads `from_iter` and `next`. The probe source is unchanged; before,
`FAMILY` in `rebuild.py` dropped these functions of the same build. Five more FDEs are equal, in both builds, with every
operand resolved: `DedupSortedIter<(u32, u32, u32), Vec<Two<Option<u64>, OutOfLine<39>>>, vec::IntoIter<_>>::next` at
`0x2673800`, `0x3656d90` and `0x4d58d20` (529 B each, one body); `BTreeMap<Bytes<32>, Four<u64, BTreeSet<u8>, [u64; 3],
bool>>::from_iter::<vec_deque::IntoIter<_>>` at `0x23a3320` (416 B); and `Vec<(Bytes<20>, Five<..>)>::from_iter` over a
`btree_map::IntoIter` at `0x5ba2870` (712 B). 2,715 B in total. The 29 earlier records are unchanged; only their
registry pointers and source offsets moved, because records are kept in address order. `0x23a3320` is registered under
`consensus`: the owner table (RE-001-node115-function-owners) gives its one caller to that component. The other four
keep `foundation`, as the rest of this packet does. The types are layout stand-ins, as above.

Added 2026-12-18: `removals()` compiles seven layouts with a 32-byte key and a value whose only owned field is a set of
one-byte keys at offset 8. The node's unwind pads in `0x1d50600` and `0x1d4a390` drop exactly that field
(`call 0x24716c0` on value + 8). The equal functions are all for `Bytes<32> => Three<u64, BTreeSet<u8>, Words<4>>`:
`remove_leaf_kv` reached from `OccupiedEntry::remove_kv` (`0x1d50600`, 839 B, `limit70`), `remove_leaf_kv` reached
from the `ExtractIfInner::next` that `retain` uses (`0x1d4a390`, 954 B, `limit70`) and `VacantEntry::insert_entry`
(`0x26dcd90`, 452 B, `limit70`). `0x26d7800` (513 B, `default`) is `VacantEntry::insert_entry` for the existing layout
`Bytes<32> => Two<(u64, u64), Shared>`; it is new only because the scan now reads `insert_entry`. 
The seventh layout, `Bytes<32> => Four<u64, BTreeSet<u8>, Words<3>, bool>`, gives `insert_recursing` `0x1c778b0`
(4,998 B, `limit70`) and `BTreeMap::remove` `0x243e020` (340 B, `default`). The node's `insert_recursing` copies the byte
at value + 56 on its own and compares it with 2: an `Option` around the value uses a `bool` niche there. With `[u64; 4]`
in place of `[u64; 3], bool` it builds 4,373 B. Both value layouts fit the removals above, which do not touch the niche;
the node may use one type for all of them. The other five layouts in `removals()` (`Key4` keys, `Option<u64>` first
field, `Bytes<32>` last field) claim no window.

## Two builds

One compiler setting does not reproduce all 15 windows. The packet compiles the same source twice:

- `default`: the release profile in `Cargo.toml`.
- `limit70`: the same, plus `-Cllvm-args=-import-instr-limit=70`. LLVM's default is 100. The flag makes ThinLTO copy
  fewer functions from one codegen unit into another.

| Equal in | Windows |
| --- | --- |
| `default` only | `0x1c6a640` `0x1c85030` `0x1cffab0` `0x1ce8960` `0x1d18080` `0x1d1c330` `0x1d40bc0` `0x34bf110` `0x3596350` `0x4ce9ca0` |
| `limit70` only | `0x1c97a60` `0x1caf870` `0x1d14110` `0x1d445e0` `0x4c77b70` `0x4cbdcb0` `0x4cca730` |
| both | `0x1c73bf0` `0x1c862c0` `0x1caa7b0` `0x1d2a3e0` `0x1d3a400` `0x1d43cc0` `0x23a13b0` `0x4cfc010` |

**The flag is a device of this probe. Nothing here shows that the node was built with it.** `0x34bf110` and `0x1c97a60`
equal the `default` and the `limit70` form of one probe function, so the node contains both forms. That fits import
decisions that differ between places in the node, but the cause is not established. `offline.log` has the length of the
form that does not match.

## Stand-ins and helper layouts

- `OutOfLine<N>` is plain words with a destructor marked `#[inline(never)]`. The node drops one field of some vector
  items by calling a separate function (for example `0x2309b80`); the stand-in makes the probe do the same. What the
  field is, is not known.
- Some layouts are compiled only so that a destructor or a tree function has more than one caller, as it has in the
  node: `Bytes<32> => Shared` and `u64 => (u64, Option<Vec<(u64, u64, u64)>>)`. Without them `0x1c862c0`,
  `0x1d18080` and `0x3596350` are not equal. No window is claimed for them.

## Checks

The comparison is the one of the [ops packet](../RE-001-node115-alt-l1map-ops/README.md): calls go to FDE starts or to
the import the source names, one source symbol goes to one place inside a body, and private constants are compared by
content or by panic location. The bodies of the called destructors are not compared here.

A function whose types all come from the standard library is named after the probe binary, not the library, so
`rebuild.py` reads both names. When one function has two different bodies in two codegen units, both are kept: the
second is named `#2`.

## Unknowns

- Types are layout stand-ins, chosen until the code was equal. A match fixes sizes and what is destroyed, not the type
  or its name. Other types can compile to the same body.
- Equal library code does not identify its caller.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-btree-owned-values/rebuild.py --build /tmp/btree-owned-values
python3 -B research/work-items/RE-002-node115-btree-owned-values/rebuild.py --compare-builds /tmp/btree-owned-values
python3 -B research/work-items/RE-002-node115-btree-owned-values/rebuild.py
python3 -B -m unittest tests.test_node115_btree_owned_values
```

The first command compiles both builds and fails if a stored body changes. The second prints the table above. The third
needs no compiler. All crates come from vendored copies under `src`. Nothing is executed.
`offline.log` is the output of all four commands, without compiler warnings about vendored crates and with local paths
shortened.
