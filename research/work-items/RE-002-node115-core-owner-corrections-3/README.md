# RE-002 node 115: rust-core owner corrections 3 (drop glue tagged rust-alloc or vendored-crates)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Lead review for issue #11390. Static analysis only; the captured binary is never run.

175 registered node 115 windows (30,120 bytes) in three foundation shards (119 windows, 25,864 bytes after the follow-up below) carried a library owner other than
`rust-core`, although each one's compiled source body is `core::ptr::drop_in_place` glue and each label starts
with `core (rustc 1.95.0)`:

| Shard | Windows | Was |
| --- | ---: | --- |
| `research/byte-windows/foundation-dequemap-variants.json` | 68 | `rust-alloc` |
| `research/byte-windows/foundation-l1pair-drop-variants.json` | 51 | `rust-alloc` |
| `research/byte-windows/foundation-rmp-result-drop-variants.json` | 56 | `vendored-crates` |

This packet retags them `rust-core`, together with the `prior_candidate` record that 74 of them keep (same id and owner). No extent, body, relocation, label, component or credit count changes: the
windows stay registered and compared, and the component stays `foundation`.

## Rule

A window belongs to the crate that defines the function item its source symbol names
(RE-002-node115-alloc-owner-corrections-2); drop_in_place glue is rust-core whatever its type parameter is
(RE-002-node115-alloc-owner-corrections-4). Tagging drop glue rust-core follows the registry convention; it is not a
claim about where the inlined deallocation bytes come from.

## Check

[correct.py](correct.py) reads [owners.json](owners.json). For each id it requires one registration with the listed
extent, the record of the same id in the writing packet's `windows.json` with the same extent, and that record's
compiled body (by `source_offset` and length in the packet's `bodies.json`) under a `_ZN4core3ptr...drop_in_place`
symbol. 74 of the windows have their registry source in RE-001-i3906-foundation-relocations-wave3 (placed bodies);
the check still resolves their compiled symbol through the original packet's record. Output: [offline.log](offline.log).

The three writing packets' `build.py` now emit `rust-core`, so a rerun keeps the tag; their README owner lines and
`MANIFEST.sha256` entries for README.md and build.py were rebound, and
`tests/test_foundation_l1pair_drop_variants_115.py` now expects `rust-core`.

## Follow-up (2026-12-23): rmp-serde windows withdrawn

The 56 windows of `foundation-rmp-result-drop-variants.json` (`drop_in_place::<Result<T, rmp_serde::decode::Error>>`)
are back to `vendored-crates`, with that packet's build.py, README and MANIFEST restored. Glue of a third-party
type is tagged with the third-party dependency elsewhere in the registry (the tokio and hyper drop glue windows,
accepted in 8b7d259fbb), so retagging these was a change of convention, not a correction. The packet now covers the
119 windows whose type parameters are alloc and core types (VecDeque, BTreeMap, Result). Rerun in offline.log.
