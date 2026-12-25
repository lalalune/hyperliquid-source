# RE-015 node 115 info-api part p01: owners of twenty-two allocated functions (twenty not info-api code)

Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue: 3921 (part list info-api-p01). Static reading only; the captured binary is not executed.

The part list allocated these functions to info-api by address proximity. This packet records who
references each one. It registers no window, changes no gate and claims no byte match. The check compares only binary-derived fields, so later registrations do not break it:
`--check` recomputes the callers of every referrer whose callers observations.json lists, also when that referrer is registered by now.

`owners.py` checks the binary digest, finds each target's `.eh_frame` FDE (`tools/fde_extents.py`),
then lists every `call`/`jmp rel32`, RIP-relative operand and `R_X86_64_RELATIVE` slot that
points at it. Candidate fields come from a byte scan of `.text`; each one is kept only when Capstone decodes an
instruction there whose target is the function (or its GOT slot). Location crates are counted from
relocated `core::panic::Location` records referenced from the FDE (byte scan, record fields validated). For each referring FDE it gives the registered window (shards plus the top-level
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
| `0x2dd6b50` | 127 | RIP-relative `lea` (function pointer) in `0x2cf9e80` | `0x2cf9e80` is called from `0x2aeaef0` and `0x2cb6500` |
| `0x2967b00` | 514 | tail `jmp` from `0x25b8400` | registered foundation `node115-i3922-server-macro-25b8400` (serde_json FeeHistory field writer); the function itself references one ruint Location |
| `0x2a66330` | 17,196 | `call` from `0x2a64be0` | its own Locations: h2 18, hyper 13, tokio 2 |
| `0x2a64be0` | 571 | `call` from registered foundation tokio `raw::poll` windows `0x2b21060`, `0x2b24dd0`; data slot `0x6449250` | its own Locations: hyper 1 |
| `0x2a64e20` | 5,380 | data slot `0x64462b0` only (no code reference) | its own Locations: hyper-fork 10, futures-util 2, tokio 2, sysroot 1 |
| `0x2aab980` | 561 | `0x2a66330`; registered foundation hyper drop `0x2aadfc0` (call and tail jmp) | none |
| `0x29e8830` | 833 | registered evm-rpc `0x29eab90` (eth_getLogs cancellation); `0x2a2cb70` (2 sites) | `0x2a2cb70` references 5 evm_rpc Locations |
| `0x22b9fe0` | 932 | registered dex-registry `0x2784e50` only | none |
| `0x2a6ab20` | 3,197 | `0x29837a0` only | `0x29837a0` references revm-context(-interface), revm-handler and revm-inspector Locations; it is called from `0x2962aa0` |
| `0x2f145c0` | 662 | GOT slot `0x64e8bc0`, used only by registered assets `0x51fbf70` (per-user spot event writer) | own Locations: l1 2 |
| `0x2f14860` | 1,128 | GOT slot `0x64e8bd8`, used by registered assets `0x51fbf70` and unregistered `0x51f9c70`, `0x51fa7a0` | referrer Locations: l1 3 each |
| `0x2f055b0` | 1,463 | GOT slot `0x64e5060`, used by unregistered `0x2a56b40`, `0x2a57250` (6 sites) | their callers are registered foundation lock-scope windows `0x29da6e0`, `0x29b26f0` |
| `0x2f0f090` | 790 | GOT slot `0x64e6d30`, used by registered info-api `0x2eeb140` (2 sites) and unregistered `0x296a390` | `0x296a390` references l1 Locations; called from `0x2a3af70`, `0x2b7d0a0`, `0x2cfa630`, `0x2cfa800` |
| `0x22b1f80` | 416 | `call` from unregistered `0x2a04660` | `0x2a04660` is called from `0x2a07040`, `0x2a098b0`, which also call the revm handler `0x2962aa0` |
| `0x22b45c0` | 1,880 | `call` (2 sites) from unregistered `0x2375e90` | `0x2375e90` is called only from registered dex-registry `0x2cf9fd0` |
| `0x2973440` | 1,182 | `call` from revm handler FDEs `0x2962aa0`, `0x29a1290` | referrer Locations: revm-handler, revm-context(-interface), revm-interpreter |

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
- `0x2a66330`, `0x2a64be0`, `0x2a64e20`, `0x2aab980`: hyper / h2 connection code and its tokio task
  poll and drop glue (dependency hyper, hyper-fork, h2). Not info-api first-party code.
- `0x29e8830`: drop glue used by evm-rpc (`eth_getLogs` cancellation and an evm_rpc function). Owner evm-rpc.
- `0x22b9fe0`: a collect helper used only by the registered dex-registry key-set collector. Owner dex-registry.
- `0x2a6ab20`: called only by the revm inspector code `0x29837a0` (evm, per `RE-015-node115-info-api-core-owners`). Owner evm.
- Batch 3. `0x2f145c0` and `0x2f14860` are reached only through GOT slots whose users are the assets
  per-user spot event writer and two l1-Location helpers beside it: owner assets (not info-api).
- `0x2f055b0`: reached only from two closures called by foundation lock-scope windows; not info-api.
  Owner open (the closures sit next to the evm-rpc ProfiledRwLock read closures; unverified).
- `0x2f0f090`: shared by info-api (`0x2eeb140`, borrowLend user state rows) and the l1 state reader
  `0x296a390`. It stays on the info-api list; this packet does not decide between info-api and l1.
- `0x22b1f80` is an alloc `Vec::from_iter` instance (136-byte source rows wrapped into 144-byte
  values) used only by `0x2a04660`, part of the evm block-execution callers of the revm handler: owner evm, dependency rust-alloc.
- `0x22b45c0`: reached only through `0x2375e90` from the dex-registry collector `0x2cf9fd0`: owner dex-registry.
- `0x2973440`: used only by the revm handler FDEs: owner evm, dependency vendored-crates.

## Unknowns

- No byte comparison is claimed here. Rebuild attempts are described in the worker notes, not in this
  packet, because their logs are not committed.

## Reproduce

    python3 research/work-items/RE-015-node115-info-api-p01-owners/owners.py --check
    (cd research/work-items/RE-015-node115-info-api-p01-owners && sha256sum -c MANIFEST.sha256)
    python3 tools/run_tests.py --only tests/test_info_api_p01_owners_115.py
