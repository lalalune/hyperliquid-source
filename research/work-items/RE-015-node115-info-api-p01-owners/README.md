# RE-015 node 115 info-api part p01: owners of eight allocated functions that are not info-api code

Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue: 3921 (part list info-api-p01). Static reading only; the captured binary is not executed.

The part list allocated these functions to info-api by address proximity. This packet records who
references each one. It registers no window, changes no gate and claims no byte match. The check compares only binary-derived fields, so later registrations do not break it.

`owners.py` checks the binary digest, finds each target's `.eh_frame` FDE (`tools/fde_extents.py`),
then lists every `call`/`jmp rel32`, RIP-relative operand and `R_X86_64_RELATIVE` slot that
points at it. For each referring FDE it gives the registered window (shards plus the top-level
registry), the crates of the panic Locations it references, and, when the referrer is itself
unregistered, its own direct callers. Output: `observations.json`; run log: `offline.log`.

## Observations (from observations.json)

| FDE | bytes | referenced by | referrer evidence |
| --- | ---: | --- | --- |
| `0x2977910` | 948 | `call` from `0x2994990` (2 sites) | referrer Locations: revm-context-interface |
| `0x2977cd0` | 948 | `call` from `0x2994490` (2 sites) | referrer Locations: revm-context-interface |
| `0x29e8ec0` | 302 | `0x2962aa0` (2), `0x29a1290`, `0x29efc10`, `0x29f0bd0` | `0x29efc10` is registered (foundation, `node115-i3929-hse2-29efc10`, labelled as a drop of revm_context `Evm<Context<..>>`); `0x2962aa0` and `0x29a1290` reference revm-handler, revm-context(-interface), revm-interpreter and revm-bytecode Locations |
| `0x29f0bd0` | 260 | `0x2962aa0` (2) | as above |
| `0x2972200` | 398 | `0x2962aa0`, `0x29a1290` | as above |
| `0x29f09e0` | 353 | `0x2a389f0` (4 sites) | `0x2a389f0` has only sysroot Locations; its callers are in registered foundation `0x29d3de0` |
| `0x2dd6b50` | 127 | RIP-relative operand (function pointer) in `0x2cf9e80` | `0x2cf9e80` is called from `0x2aeaef0` and `0x2cb6500` |
| `0x2967b00` | 514 | tail `jmp` from `0x25b8400` | registered foundation `node115-i3922-server-macro-25b8400` (serde_json FeeHistory field writer) |

`0x2977910` and `0x2977cd0` are 948 bytes each and differ only at 8 bytes: four 2-byte groups at
offsets 0x32, 0x19b, 0x1f6 and 0x300, all inside RIP-relative displacements (GOT seed load,
two grow calls, the storage-load call).

## Inferences

- `0x2977910` / `0x2977cd0` are evm code from the published revm crates (dependency vendored-crates),
  not info-api. `RE-011-node115-sstore-warm-source` already documents `0x2994990` as the SSTORE
  handler whose host call is `0x2977910`. Read against revm-context 41.0.0, the body is the inlined
  `Journal::sstore_skip_cold_load` path behind the `Host` impl of `Context`: a state-map lookup, then
  the touch flag (`or 4`) with a 0x58-byte journal entry of tag 2, then an out-of-line
  `sload_concrete_error` call. The two copies are two instances that differ only in callees.
- `0x29e8ec0` is the drop of the revm `Context` (called first by the registered `Evm` drop
  `0x29efc10`). `0x29f0bd0` and `0x2972200` are drop glue used only by the revm handler FDEs
  `0x2962aa0` / `0x29a1290`. Owner evm, dependency vendored-crates.
- `0x2dd6b50` boxes a 40-byte value as a trait object (vtable `0x64513f8`). It is reached only as a
  function pointer stored by `0x2cf9e80`, whose callers `0x2aeaef0` and `0x2cb6500` are node start-up
  code (node-runtime, see `RE-015-node115-info-api-core-owners`). Owner node-runtime or one of its
  dependencies.
- `0x2967b00` is the `alloy_serde::quantity::vec::serialize` instance that `0x25b8400` tail-calls
  (`RE-011-i3922-evm-rpc-server-macro` records that relocation with this symbol). Owner: dependency
  alloy_serde, used by evm-rpc.
- `0x29f09e0`: not info-api; its owner stays open (only sysroot Locations, foundation lock-scope callers).

## Unknowns

- No byte comparison is claimed here. Rebuild attempts are described in the worker notes, not in this
  packet, because their logs are not committed.

## Reproduce

    python3 research/work-items/RE-015-node115-info-api-p01-owners/owners.py --check
    (cd research/work-items/RE-015-node115-info-api-p01-owners && sha256sum -c MANIFEST.sha256)
    python3 tools/run_tests.py --only tests/test_info_api_p01_owners_115.py
