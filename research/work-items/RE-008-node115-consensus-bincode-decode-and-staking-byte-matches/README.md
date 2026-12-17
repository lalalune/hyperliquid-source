# RE-008: node #115 pure first-party `consensus` (`bincode-fork::Decode`/`Encode` + heartbeat window) & `staking` (delegation epoch balance) compiled-byte matches

- **Target binary**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Scope**: 16 strictly disjoint, zero-overlap, 100.00% relocation-qualified pure first-party `.text` FDEs (`3,871 B` total; `3,708/3,871 = 95.79%` raw-equal, `0` non-relocation byte differences, `#![forbid(unsafe_code)]`, `0` external crates.io dependencies):
  - **`consensus`** (`14` FDEs = `3,188 B`):
    - 7 `bincode-fork::Decode` FDEs (`2,379 B`, two-crate ThinLTO `bincode_fork` rlib + `cs_decode` bin with `-C lto=thin -C codegen-units=16`)
    - 6 `bincode-fork::Encode` FDEs (`624 B`, single-unit `rustc +1.95.0 -C lto=off`: `<L1Map<Validator, (Round, Signature)> as Encode>::encode` × 3 + `<SignedBlock as Encode>::encode` × 3)
    - 1 pure `consensus` business-logic FDE (`185 B`: `HeartbeatTracker::record_heartbeat_window` at `0x5a71e20`)
  - **`staking`** (`2` FDEs = `683 B`):
    - 2 pure `staking` delegation epoch-balance accounting FDEs (`CStaking::debit_delegation_epoch_min` at `0x42258d0`, `348 B`; `CStaking::credit_delegation_epoch_balance` at `0x4225a30`, `335 B`)

## Direct Observations

1. **Exact FDE extents & strict `SHT_RELA` relocation-qualified equivalence (`tools/byte_progress.py::compare`)**:
   - All 16 start/end VAs match exact `.eh_frame` FDE boundaries in `work/index/node-115-fde.tsv`.
   - Live offline compilation with `rustc +1.95.0` produces 16/16 exact-length bodies with `0` non-relocation byte differences (`3,708/3,871 = 95.79%` raw-equal) under strict ELF `SHT_RELA` relocation masking.
   - Zero overlaps internally, against live `research/byte-windows.json`, and across all compiled-byte/census/thinlto/wave/gate-closure/identity sibling packets across all VA key spellings.
2. **Concrete binary anchors verified directly in `artifacts/node/115/hl-node`**:
   - `.rodata` type-name strings on all 5 `Option<T>::decode` FDEs:
     - `0x4e05180` & `0x232b370`: `"core::option::Option<node::consensus::types::Qc>"` (calling `0x5968d20` & `0x2e3c2e0`)
     - `0x232b210`: `"core::option::Option<node::consensus::heartbeat::HeartbeatSnapshot>"` (calling `0x2702800`)
     - `0x4e05020`: `"core::option::Option<node::consensus::rpc::RpcResponse>"` (calling `0x5824570`)
     - `0x4e052f0`: `"core::option::Option<alloc::sync::Arc<alloc::vec::Vec<(l1::node_types::abci_block::ConsensusTxHash, node::consensus::tx::Tx)>>>"` (calling `0x5824840` & `0x5a437d0`)
   - `.data.rel.ro` (`R_X86_64_RELATIVE`) -> `.rodata` `Location` anchors:
     - `0x5a71e20`: `node/src/consensus/heartbeat_tracker.rs:208:39` (calling `0x57d37c0` & `0x4d55380`)
     - `0x42258d0`: `l1/src/qtys/impl_wei.rs:6:1` (calling `0x4557ad0` and GOT bug-log sink `0x64e4ea8 -> 0x4524e40`)
   - Direct `.text` call-target anchors on all 16/16 FDEs:
     - `0x5821020` & `0x2cd7830`: `0x5821540` & `0x2cd7d90`
     - `0x4de6640`, `0x4de6670`, `0x4de66a0`: `(0x5200e60, 0x5827c90)`, `(0x5200810, 0x58267a0)`, `(0x51ffde0, 0x58263c0)` (directly called by Slice 17 `<Block as Encode>::encode` FDEs `0x5966e40`/`0x5967290`/`0x5967060`)
     - `0x5829040`, `0x5829210`, `0x58292c0`: `(0x5966e40, 0x59680a0)`, `(0x5967060, 0x59681d0)`, `(0x5967290, 0x5967f70)`
     - `0x4225a30`: `0x4557ad0` (`VecDeque::binary_search_by`) & `0x42320d0` (bug-error sink); both `0x42258d0` and `0x4225a30` are called by `0x3c34fd0` (which calls `CStaking` epoch-history lookup `0x3be6f50` and sits in the `CStaking` cluster `0x3c34fd0..0x3c3854e`).
3. **Adversarial negative controls (`4/4` rejected)**:
   - Non-relocation 1-byte mutation rejected by `byte_progress.compare`.
   - Truncated body rejected by `byte_progress.compare`.
   - Bogus direct call-target anchor rejected by `verify_anchors`.
   - Synthetic overlapping interval rejected by `check_disjointness`.

## Inferences

- `0x5821020` and `0x2cd7830` are cross-CGU monomorphizations of `<Signature as bincode_fork::Decode>::decode` decoding `(r: [u64; 4], s: [u64; 4], v: u8)`.
- `0x4e05180`/`0x232b370`, `0x232b210`, `0x4e05020`, and `0x4e052f0` are `<Option<T> as bincode_fork::Decode>::decode` monomorphizations for consensus wire types (`Qc`, `HeartbeatSnapshot`, `RpcResponse`, and `Arc<Vec<(ConsensusTxHash, Tx)>>`).
- `0x42258d0` and `0x4225a30` implement the delegation balance debit (`total -= amount; min_epoch_balance = min(min_epoch_balance, total)`, logging underflow via `l1/src/qtys/impl_wei.rs:6:1`) and credit (`total = total.checked_add(amount)`, reporting bug discriminant `0xc3` on overflow) inside `CStaking`.

## Unknowns & Limits

- Stub callees (`dec_u64x4`, `ext_*`, `vd_bsearch`, `record_loc`, `collect_hb`, `report_staking_bug`, `logic_stubs::{get_now, bug_log}`) represent ABI-equivalent external boundaries; their own bodies are outside this 16-FDE packet.
- Static verification only; captured binaries are never executed.
- Consolidation into `research/byte-windows.json` and `research/progress.json` is intentionally deferred to the Wave-8 consolidation pass.

## Reproduce

```sh
(cd research/work-items/RE-008-node115-consensus-bincode-decode-and-staking-byte-matches && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-008-node115-consensus-bincode-decode-and-staking-byte-matches/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_consensus_bincode_decode_and_staking_byte_matches_115 -v
```

## Heartbeat replay after the node Location census

Issue #3926 closure validation on node #115 stopped at the overlap check for
`0x5a71e20..0x5a71ed9`. The [node source census](../RE-012-node115-node-src-location-fde-census/README.md)
lists the same 185-byte FDE, SHA-256
`471452c267ec5af9467426df462fe20158e3148277851a788dcf03522e64a77a`,
because `0x5a71e3d` references heartbeat_tracker.rs:208:39. Its observations
carry no byte claim. The former recursive check treated every census FDE
as a competing rebuild. Only that census's observational FDE list is omitted
when its no-identity limitation is present. The registry, other fields and
all competing byte claims still participate. The original comparison records
are unchanged. Replay with `python3 -B verify.py --self-test` in this packet.
