# RE-002: give 264 byte windows the owner their code has

- Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Issues: #3929, #11390. Changes only the `dependency`, `component` and `label` fields of registered windows. Bytes, extents,
  sources and relocations stay as they are. No gate change and no new comparison.

## Question

Which registered windows credited to the Rust libraries (`rust-core`, `rust-alloc`, `rust-std`) are code of another crate or of the node?

## Rule 1: impls of a foreign trait, 255 windows, 104,641 bytes

An impl of a trait from crate C for a std type, such as `<Vec<u8> as bytes::BufMut>::put` or the `serde_core` visitors of
`Vec`, `BTreeSet` and `PhantomData`, is written in crate C. The orphan rule allows no other place. `owners.py` selects
every window whose label names such an impl for `bytes` or `serde_core`: 191 `serde_core` windows, 96,864 bytes, and 64 `bytes`
windows, 7,777 bytes. They become `vendored-crates`. `locations.py` counts how many also reference a panic
`Location` in that crate own source; the result is in `offline.log`.

## Rule 2: the printed literal contradicts the label, 9 windows

Each of these bodies loads one string and its length and calls the formatter. The string decides what the function is:

| Windows | Old label | Literal | Corrected owner |
| --- | --- | --- | --- |
| 0x1529cc0, 0x16f0ff0, 0x26a1c00, 0x38db760 | action-wire formatting error Debug, `rust-core` | `usize` | `serde_core` visitor `expecting`, vendored-crates; entry 3 of `serde` expecting vtables |
| 0x1465190 | foundation `SystemTimeError` Display, `rust-std` | `Failed to parse the request body as JSON` | axum, vendored-crates; passed by axum `JsonRejection` Display at 0x1465260 |
| 0x292dd30, 0x44dc290, 0x4d9c2d0 | foundation `SystemTimeError` Display, `rust-std` | `adjacently tagged enum VaultRelationship` | first-party `Visitor::expecting`, component vaults, like the registered first-party `expecting` windows next to them |
| 0x41d5000 | copy of `BorrowError` Display, `rust-core` | `could not convert slice to array` | `TryFromSliceError` Display, rust-core |

## RE-008 owner replay

On `bb8ab844fc8f173842478e8776f897028c0d3e35`, the owner check found 16 differences and the rule derived nine more
implementations. Fifteen existing `Option` rows had reverted to `rust-core`. The added rows cover one `Option`, one
`PhantomData` seed, three `VecDeque` visitors and four `BTreeSet` visitors. The RE-008 compiler symbols name
`serde_core` 1.0.229 implementations in `src/de/impls.rs` (`Option` and the collection visitor macro) and
`src/de/mod.rs` (`DeserializeSeed` for `PhantomData`). Only the dependency changes in these 24 records.
Their 7,870 bytes still include 134 unresolved relocations. The archived comparisons give 7,359 equal raw bytes
and 7,334 equal non-relocation bytes. Shared bodies do not establish the identities of the payload types.

The sixteenth difference is the more specific registered label for `0x41d5000`. Its RIP-relative load points to
`0x457780`, the slice conversion diagnostic in rule 2. Keep the current label, its distinct referent and the
earlier correction text in `previous_label`. No bytes or coverage are added.

## Later registration

6d100236e8 registered `0x4820aa0` (364 bytes, `BTreeSet` `SeqVisitor::visit_seq` of `serde_core`) as `rust-alloc`, so rule 1
selected 256 windows. Its registry row now carries `vendored-crates`; `corrections.json` keeps the windows it had.

## Limits

- Rule 1 relies on the demangled names in the labels. Windows without a name in the label are not covered.
- `VaultRelationship` is assigned to vaults by its name only; the type own source location was not traced.
- Other foreign traits than those of `bytes` and `serde_core` were not searched.

## Replay

```sh
p=research/work-items/RE-002-node115-library-owner-corrections
python3 $p/owners.py --derive
python3 $p/owners.py --check
python3 $p/locations.py
```
