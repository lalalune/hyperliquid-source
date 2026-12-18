# RE-011 #3922: EVM RPC in-place vector collector residual

- **Target**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Function**: `0x231d650..0x231d71a`, 202 bytes, body SHA-256 `f7a1043f3f73aa013e81e25a1df5ed697076ad017f0f00194daaaa021d381581`.
- **Scope**: one exact FDE, its two direct EVM-handler xrefs, static semantics, and independently authored safe-Rust compiler controls.
- **Result**: negative extent-mismatch evidence. No source body matches the target; no registry, generated catalogue, or gate change is made.
- Static/offline analysis only. The captured node was not executed and no RPC/public networking, signing, or keys were used.

## Novelty and bounded question

The live RPC-owned inventory classifies this FDE as `evm_rpc-referrers-only`; it has no registered body window. Searches of current work-items found only residual/inventory/caller references, not a dedicated reconstruction or comparison. The two direct callers are the still-unmatched handler functions `0x2a238e0` and `0x2a26d40`.

The question is whether the body is `alloc::vec::in_place_collect::from_iter_in_place` for a 40-byte element, and whether a small safe `IntoIter`/`map`/`collect` source reproduces it. An existing matched 72-byte specialization at `0x231b820` supplies the sysroot-family lead, not candidate bytes or target credit. This packet independently tests the 40-byte body.

## Exact boundary and xrefs

Replay authenticates the complete target and uses `tools/fde_extents.py` to assert:

| Field | Value |
| --- | --- |
| FDE record | `0x10f6b74` |
| CIE | `0x103d604` |
| FDE body | `0x231d650..0x231d71a` |
| LSDA | `0x20f0f0` |
| Direct xref | `0x2a241d9` in `0x2a238e0` → `0x231d650` |
| Direct xref | `0x2a279c1` in `0x2a26d40` → `0x231d650` |

The body and both call sites are retained in `disassembly/target-and-xrefs.txt`.

## Observed static semantics

The target reads an `IntoIter`-compatible four-word layout: allocation pointer, current pointer, capacity, and end pointer. It moves every remaining 40-byte element forward to the allocation start using two 16-byte vector copies, one 32-bit copy, and one 16-bit copy. It advances the source iterator pointer to the end, computes the remaining element count with division by 40, returns a vector containing the original capacity/allocation and computed length, and invokes iterator cleanup.

The normal path calls `0x27870e0` and the registered `IntoIter` drop at `0x2829630`. The unwind path calls `0x2302a30`, then resumes at `0x63f0a50`; a cleanup failure reaches `panic_in_cleanup` through the GOT. These observations support the inferred `from_iter_in_place` family. The exact element type, map closure, and original source expression remain unknown.

## Independent compiler controls

All controls use rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units, no external dependencies, and `--offline --locked`. The primary model is safe Rust with `#![forbid(unsafe_code)]`:

```rust
iter.map(|entry| entry).collect::<Vec<Entry>>()
```

Its representative `Entry` is 40 bytes and owns a `Vec<u8>`. The type is a compiler probe, not a recovered RPC element type.

| Control | Body | Body SHA-256 | Result |
| --- | ---: | --- | --- |
| Target | 202 B | `f7a1043f3f73aa013e81e25a1df5ed697076ad017f0f00194daaaa021d381581` | Exact native FDE |
| Primary non-`Copy` in-place map | 222 B | `187d5d2d586cea177ac3c72325d4890ef37fe26b1963579a4b5208c1718bbec6` | Extent mismatch; inline remainder-drop loop, no target-equivalent landing pads |
| Plain `IntoIter::collect`, no map | 367 B | `f9d260950bb8bdcaa0021aae1c9cef80521d782602a458626bedb6cc907e8fda` | Wrong generic family; `SpecFromIter::from_iter` capacity/reallocation paths |
| Potentially unwinding custom drop | 330 B | `1b859a421b26bbca8dcc98aca94c143a465f61b7fc615531892956c14c8d1a77` | Extent mismatch; different drop loop, wrapper, and cleanup code |

No aligned-byte score or normalization is applied across unequal extents. Complete bodies and disassemblies are retained under `bodies/` and `disassembly/`. The primary model's two authored tests pass, covering empty, full, and partially consumed iterators plus nonuniform and 257-byte payloads. These tests validate only the candidate's safe-Rust semantics, not target runtime behavior.

## Relocation masks and corruption controls

All five target external transfers are decoded and retained. The mask covers 20 bytes, leaving 182 non-relocation bytes.

| Body offset | Destination | Meaning |
| ---: | ---: | --- |
| 127 | `0x27870e0` | In-place collection guard/cleanup |
| 146 | `0x2829630` | Registered `IntoIter::drop` |
| 176 | `0x2302a30` | Nested in-place unwind cleanup |
| 192 | `0x63f0a50` | `_Unwind_Resume` |
| 198 | GOT `0x64df4c0` → `0x1680cab` | `core::panicking::panic_in_cleanup` |

The mask self-test compares the target with itself only to verify the record; it is not source-body credit.

- Non-relocation flip at offset 0: 201/202 raw and 181/182 non-relocation equality; rejected.
- Relocation flip at offset 127: 201/202 raw, 182/182 non-relocation equality; mask behavior retained, but the changed destination `0x27870df` is separately rejected.
- The same relocation flip without its required mask is unqualified and rejected.
- Any target-body mutation changes the authenticated body hash.

All controls are recorded in `comparison.json`.

## Replay

From the repository root on Linux x86-64:

```sh
CARGO_NET_OFFLINE=true python3 research/work-items/RE-011-i3922-evm-rpc-vec-in-place-residual/replay.py
sha256sum -c research/work-items/RE-011-i3922-evm-rpc-vec-in-place-residual/MANIFEST.sha256
```

Replay builds all three controls in fresh temporary directories, runs only the primary authored tests, verifies the committed bodies/disassemblies/JSON, authenticates the FDE and both xrefs, and checks every mask and corruption control. `replay.py --write` regenerates the packet records. Exact compiler and test output is in `offline.log`.

## Limits

- No exact, relocation-qualified, or aligned-byte match is claimed.
- The 40-byte element layout and collector family do not identify the RPC element's fields or map closure.
- The candidate tests are not captured execution, RPC execution, or target differential testing.
- No transitive callee identity, LSDA equivalence, whole-handler identity, whole-node equivalence, or completion-gate credit is claimed.
- `make catalogue` refreshes only the generated documented-work-item inventory counts in `docs/PROGRESS.md` and `docs/assets/research-progress.svg`; no byte registry or acceptance gate changes.
