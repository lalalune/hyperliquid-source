RE-010 / issue 3912: VecDeque Debug::fmt for orderbook element types
=====================================================================

Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Result (from `offline.log`)
---------------------------
Four complete #115 FDEs are reproduced by rustc 1.95.0 from `main.rs` (std only, MIT):

| #115 extent | bytes | function | raw-equal | non-relocation diff |
|---|---|---|---|---|
| 0x582bcf0..0x582bde9 | 249 | `<VecDeque<Oid> as Debug>::fmt` | 235 | 0 |
| 0x24e9ec0..0x24e9fb9 | 249 | `<VecDeque<Oid> as Debug>::fmt` (second copy) | 233 | 0 |
| 0x24e9fc0..0x24ea0c9 | 265 | `<VecDeque<PriorityDequeEntry> as Debug>::fmt` | 249 | 0 |
| 0x582bdf0..0x582bef9 | 265 | `<VecDeque<PriorityDequeEntry> as Debug>::fmt` (second copy) | 251 | 0 |

The remaining bytes are the four relocation fields of each body (relocation-qualified, not raw-equal).
The compiled object relocation targets are identified in the node (records.json `relocation_targets`):
- `"["` literal (node 0x46eadc) and `"]"` literal (node 0x46e84e);
- GOT slot 0x64dfa40 for `core::fmt::builders::DebugList::entry`, whose dynamic relocation in the
  node points to 0x167e150 (registered as `DebugSet::entry`; see inference below);
- the element `&T: Debug` vtable, whose fmt slot in the node is the registered `<&Oid as Debug>::fmt`
  (0x5941a80, 0x241ed40) or `<&PriorityDequeEntry as Debug>::fmt` (0x241e8d0, 0x51acd10) of the
  same copy.

Build: `rustc +1.95.0 --edition=2021 --crate-name vd -C opt-level=3 -C lto=thin -C codegen-units=16
-C save-temps main.rs`; bodies are read from the `.rcgu.o` objects. A second fresh build reproduces
records.json and bodies.bin byte for byte (`build.py OUT --check`).

Negative control (logged): without ThinLTO the same source gives 210-byte fmt bodies with
`DebugList::entries` out of line, so the #115 shape needs the ThinLTO pipeline.

Observations, inferences, unknowns
----------------------------------
- Observed: body layout (cap/ptr/head/len ring buffer, two slices, 8- or 32-byte stride), the
  literals, the GOT call and the element vtables above.
- Inferred: 0x167e150 is the identical-code-folded body of `DebugList::entry` and `DebugSet::entry`
  (both are the same `DebugInner::entry` wrapper); the registry label names `DebugSet::entry`.
- Inferred: `Oid` and `PriorityDequeEntry` are the orderbook types named by the registered element
  Debug impls (`PriorityDequeEntry { time, key }`, from its Debug literals). Only the element size
  and the vtable reach these bodies; `Opaque8`/`Opaque24` in main.rs are layout stand-ins, not the
  real field types.
- Unknown: which orderbook structs hold these deques (the fmt functions are reached only through
  the vtables at 0x64b6be0, 0x642fdf8, 0x642fd78 and 0x64a38b8).

Registry: shard `research/byte-windows/orderbook-vecdeque-debug.json`, component `orderbook`,
dependency `rust-std` (alloc generic over first-party element types). Not first-party action-wire
credit; allocated to action-wire-p01 by address proximity only.
