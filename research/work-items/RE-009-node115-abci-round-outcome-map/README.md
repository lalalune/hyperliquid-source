# RE-009 #3923 · apply_block round-outcome map helpers

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what does `apply_block` (0x2d23610) store per round, and can its
container helpers be rebuilt? None of these 30 bodies had a registered window.

## Result

30 complete FDE bodies, 7,983 bytes, are relocation-qualified. Every
relocation field is bound to a #115 destination. They are compiler drop glue
and standard-library generics over one first-party layout, so every window is
dependency-tagged (`rust-core`, `rust-alloc`). **None of it adds to the first-party
abci count, and no gate changes.** The caller 0x2d23610 stays open.

| Role | #115 bodies | Bytes each |
| --- | --- | ---: |
| drop `Bundle` | 0x2ddfaa0 0x242d350 0x2300ff0 0x26ab2b0 0x1c54f90 0x5b11f60 | 96 |
| drop `(u64, Bundle)` | 0x24ad3c0 | 96 |
| drop `Vec<Bundle>` | 0x2de4f80 0x2303a90 0x2aa32c0 | 183 |
| drop `Vec<(u64, Bundle)>` | 0x2430e80 0x2304840 | 199 |
| drop `Executed` | 0x230d1e0 0x230c350 0x5b20c00 0x5b1f750 | 60 |
| drop `Vec<Executed>` | 0x2dfb1e0 0x2312100 0x5b26500 | 209 |
| drop `Vec<Executed>`, far outcome drop | 0x5a4eda0 0x56373e0 | 241 |
| `vec::IntoIter<(u64, Bundle)>::drop` | 0x28281b0 | 184 |
| drop of the `btree_map::IntoIter` guard | 0x2481850 | 164 |
| `BTreeMap<u64, Bundle>::drop` | 0x247a260 | 260 |
| `VecDeque<(u64, Bundle)>::drop` | 0x24feb30 | 337 |
| `VecDeque::binary_search_by` on the `u64` | 0x24c8560 0x57f8cd0 | 289 |
| `VecDeque::insert_mut` | 0x24be7c0 | 297 |
| B-tree `bulk_push` | 0x1d09a40 | 2,806 |
| `BTreeMap::from_iter(VecDeque)` | 0x23b8e90 | 389 |

## Observations

- `Bundle` is 56 bytes: 32 plain bytes, then a `Vec` of 64-byte items. The item
  drop is 0x230f410 (0x5b232a0 in the second family), already registered by
  [RE-001-node115-foundation-zip](../RE-001-node115-foundation-zip/README.md) as
  `Result<Row, String>`. That packet pairs the same rows with `([u8; 32], u64)`.
- `apply_block` keeps a sorted `VecDeque<(u64, Bundle)>` or a
  `BTreeMap<u64, Bundle>` in one niche-tagged value. At 0x2d23d6e it searches the
  deque. If the key is absent and the length is at least 0x40 (0x2d23d81), it calls
  0x23b8e90 to build the tree; otherwise it inserts at the found index (0x2d23e62).
  This is the `L1Map<u64, V>` shape and the 64-row limit of
  [history-pop-first](../RE-009-node115-abci-history-pop-first/README.md).
- `Executed` is 360 bytes: a 240-byte value with its own drop (0x2309b80 or
  0x5b1d0f0, open), then one outcome at +0xf0.
- `VecDeque::grow` and `driftsort_main` are reached through the GOT. The probe
  reproduces that only when the pair type and one use of each generic live in an
  upstream crate.

## Inferences and unknowns

- Inferred: the 32 plain bytes are a digest and the `u64` is a round or height.
  The bytes prove only width, alignment and ordering. Names in the probes are ours.
- `Head`, `FarOutcome` and, in `rounds.rs`, `Item` are opaque stand-ins. They fix
  size and unwind behaviour and keep the call out of line; their bodies are not claimed.
- 0x24c8560 and 0x57f8cd0 contain no relocations, so the bytes show a `u64` key at
  +0 of a 64-byte element and nothing more about the value.
- Open callees: 0x2309b80, 0x5b1d0f0, 0x1c5b790, 0x23729f0. Also open: 0x2372650
  (926 bytes, `BTreeMap` back to deque), which no probe here reproduces.
- The probes use three build settings (see `record.py`). That shows which settings
  reproduce each body, not which settings built #115.
- LSDA and unwind metadata are not compared.

`only_apply_block` in [compiled.json](compiled.json) is true when every chain of
direct calls or jumps to a body ends in 0x2d23610, 0x5a04e40 or 0x5a06600 and no
function on it has its address stored by a relative relocation. Those 23 windows are
owned by `abci`; the other 7 are tagged `foundation`.

## Correction

`node115-fp-abci-tree-intoiter-drop-59d11c0` was registered as first-party abci
code. It is alloc's `IntoIter::drop`, so it now carries `dependency: rust-alloc`
and leaves the first-party count (188 bytes).

## Evidence

- Change types: non-ui
- Proof of change: 30 bodies with no earlier window, compared in [compiled.json](compiled.json).
- Test results: [test_abci_round_outcome_map_115.py](../../../tests/test_abci_round_outcome_map_115.py)
- Runtime logs: [offline.log](offline.log), rustc 1.95.0. No captured code was run.
- Controls, all rejected: a 24-byte bundle head, 16 codegen units for the `Vec<Bundle>`
  drop, reversed key order, and a crate-local pair type for `insert_mut` and `from_iter`.
  Each body with relocations also rejects an opcode mutation and detects a destination mutation.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-round-outcome-map/record.py --out work/round-outcome
python3 -B -m unittest tests/test_abci_round_outcome_map_115.py
(cd research/work-items/RE-009-node115-abci-round-outcome-map && sha256sum -c MANIFEST.sha256)
```

Pass --write to regenerate bodies.bin and compiled.json.
