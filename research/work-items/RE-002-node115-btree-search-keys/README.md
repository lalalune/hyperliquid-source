# RE-002 node 115: B-tree searches, removals and bulk builds and L1Map ring searches for seven key types

Status: **20 windows, 16,594 B, equal outside relocation fields.** One rustc 1.95.0 cargo release build of this crate
(ThinLTO, codegen-units 256, prefixed jemalloc) reproduces ten complete `NodeRef::search_tree` FDEs, five complete
`VecDeque::binary_search_by` FDEs (the ring search inside `L1Map::entry`) and two complete B-tree removal FDEs of #115, plus three complete `NodeRef::bulk_push` FDEs (the build of a `BTreeMap` from a sorted,
deduplicated `Vec`). Exception tables are equal and every relocation operand resolves consistently. This packet closes no gate. All twenty are
standard-library monomorphs: they are registered with dependency `rust-alloc`, under the component that
`RE-001-node115-function-owners/owners.tsv.gz` names for the function (`foundation` where it names none).

## Observations (from [records.json](records.json); raw commands and outputs in [offline.log](offline.log))

| Key (as compared in #115) | Value stand-in | search_tree windows | binary_search_by windows |
| --- | --- | --- | --- |
| `ruint::Uint<256, 4>` (ruint **1.20.0**) | `Words<4>` | 0x1d65ea0 0x35bf5a0 0x4d38690 (277 B each) | 0x24cc730 (582 B) |
| `E2 = enum { A(bool), B(u64, F3) }`, `F3` a fieldless 3-variant enum | `u64` | 0x1d65bc0 0x4d38430 (338 B) | 0x24cd150 0x57fa110 (761 B) |
| same `E2` | `Words<5>` | 0x1d665c0 0x35bde50 0x4d389a0 (338 B) | 0x24c9470 (743 B) |
| `(&str, &str)` (a set: no value) | `()` | 0x1d659b0 (368 B) | - |
| `(Bytes<32>, u64, u64)` | `Words<8>` | 0x1d655e0 (317 B) | 0x24cce40 (775 B) |

Bulk builds for `BTreeMap<SK, u64>`, where `SK` is a `[u8; 16]` whose `PartialEq` and `Ord` compare the two arrays as byte
slices (`self.0[..] == other.0[..]`): 0x1d19000, 0x35981f0 and 0x4cea620 (2,229 B each, one shape). owners.tsv names
`sysroot:alloc` for all three; they are registered under `foundation`. The node's inlined `DedupSortedIter::next` keeps
the peeked key in memory and compares it with `pcmpeqb`/`pmovmskb`. A derived `PartialEq` on `[u8; 16]` (or `[u64; 2]`,
`[u16; 8]`) lets LLVM keep the key in two registers and compare with `xor`/`or` instead: 2,132 B, similarity 0.661.

Removals for `BTreeMap<u8, Box<dyn Any>>` (a one-byte key and a boxed trait object; the unwind path calls the shared
boxed-object destructor 0x15698e0): `OccupiedEntry::remove_kv` 0x156edc0 (233 B) and `Handle::remove_leaf_kv`
0x149ca30 (2,846 B). owners.tsv names `sysroot:alloc` for both; they are registered under `foundation`.

## Inferences

- The key types follow from the comparison code: a subtract-with-borrow chain over four limbs that tests equality
  before the borrow (ruint 1.19.0/1.20.0 `algorithms::cmp`; 1.21.1 tests the borrow first and builds 247 B instead of
  277 B; 1.18.0 loops over limbs); a tag byte, a `bool` compared by subtraction and a byte compared as an `isize`
  discriminant; a 16-byte vector compare from memory (slice equality on `[u8; 16]`); two `(ptr, len)` slices compared with `memcmp`; a 32-byte `memcmp` then two `u64`s.
  So the node links a ruint release with the 1.19/1.20 comparison. versions.tsv lists 1.18.0 and 1.21.1 from panic
  locations; the node may hold more than one ruint. Only 1.20.0 was built here.
- Values only set the node layout (`Words<N>` = `[u64; N]`); `u8` and `Box<dyn Any>` stand for any one-byte key and
  any boxed trait object. All names are stand-ins; the node's real type names
  are not known.

## Unknowns

- 0x1d660c0 and 0x4d387b0 (247 B each, `search_tree`, one-byte key with `None` = 2 ordered greatest, `bool` payload
  ordered in reverse, 24-byte value) are **not** matched. `Reverse<Option<bool>>` builds 271 B and
  `enum { A(Reverse<bool>), B }` 251 B (same `None` path, one constant folded differently). See offline.log.
- The probe crate also holds stand-ins that match nothing (`E3`, `K1`, `Reverse<Option<bool>>`); they claim no window.

## Reproduce

`python3 rebuild.py` replays bodies.bin against #115. `python3 rebuild.py --build DIR` recompiles (needs rustc 1.95.0
and ruint 1.20.0 from crates.io; the other dependencies are vendored paths in this repository).
`tests/test_node115_btree_search_keys.py` checks the replay, the rejection of a changed byte or table, and the registry rows.
