# RE-002 #11389: owners of the four large revm and h2 leads (no byte credit)

Issue #11389, remaining-work item 2, asks for the owner and source variant of `0x433e7a0`, `0x4345480`,
`0x151d0f0` and `0x2a66330`. This packet records the evidence. It registers no windows and compares no bytes.

## Observations (from `owners.py`, raw output in `offline.log`)

`owners.py` disassembles each function, follows every rip-relative operand to a 24-byte `core::panic::Location`
(pointer filled from its `R_X86_64_RELATIVE` relocation), keeps the `z_vendor` file, line and column, and scans
`.text` for direct `call`/`jmp` rel32 to the function start.

| Start | Bytes | Location crates | Direct callers |
| --- | ---: | --- | --- |
| `0x433e7a0` | 22,684 | revm-handler (frame, pre/post_execution), revm-inspector `handler.rs` 206 and 212, revm-interpreter, revm-context(-interface), revm-bytecode | none (reached through a GOT slot, see RE-011-node115-evm-function-ownership) |
| `0x4345480` | 22,298 | the same revm crates, **no revm-inspector** | 8, all in unregistered code: `0x2962151`, `0x2c73778`, `0x434c72d`, `0x4353a74`, `0x4353adc`, `0x54881a9`, `0x548b2e9`, `0x5ace3a1` |
| `0x151d0f0` | 21,549 | h2 only: `proto/connection.rs`, `codec/framed_read.rs`, `codec/framed_write.rs`, `proto/go_away.rs`, `proto/settings.rs` | 1: `0x1604d5e` in `node115-w2-thinlto-1604c90`, `<h2::client::Connection<T,B> as Future>::poll` |
| `0x2a66330` | 17,196 | h2 `server.rs` and `proto/connection.rs`, hyper `proto/h2/server.rs`, `server/conn.rs`, `common/exec.rs`, tokio `read_buf.rs`, `runtime/context/current.rs` | 1: `0x2a64c66` in `node115-hhinst-2a64be0`, hyper 0.14 `NewSvcTask` poll |

## Inferences

- `0x433e7a0` and `0x4345480` are two instantiations of the revm 41 handler execute path (frame loop with
  pre- and post-execution inlined). `0x433e7a0` is the inspector variant (`InspectorHandler` Locations), `0x4345480`
  the plain one. Both are dependency code (`revm-handler`), not first-party evm credit. The owners table
  (RE-001-node115-function-owners) had both as `unknown` ("only Locations of several libraries"); the deepest
  frame here is revm-handler, so the owner is `crate:revm-handler`.
- `0x151d0f0` is `h2::proto::connection::Connection<T, client::Peer, B>::poll` (client side), dependency h2.
- `0x2a66330` is hyper 0.14 server HTTP/2 `proto::h2::server::Server<..>::poll` with the h2 server handshake and
  connection poll inlined; owner hyper (dependency), matching the owners table lead.
- Source variant: the optional `--fit` check (whether each Location's line and column point at a non-blank character
  of a release's source) gives zero misses only for h2 0.3.26 on `0x151d0f0`, and for h2 0.3.26/0.3.27 plus
  hyper 0.14.29/0.14.32 on `0x2a66330`. For the revm functions revm-handler 20.0.3 and 41.0.0 both fit and 43.0.3
  misses 5 of 10. This is consistent with the pinned versions in shared findings (h2 0.3.26, hyper 0.14.29,
  revm 41.0.0) but on its own is a weak test, not a proof.

- The eight callers of `0x4345480` are first-party (`--caller-functions`, last block of `offline.log`): `0x2c71eb0`,
  `0x5486720` and `0x54897e0` carry `l1/src/evm/hyper_evm.rs`, `l1/src/spot_meta.rs` and `l1/src/qtys` Locations, and
  `0x4353990` carries `l1/src/spot_meta.rs`; `0x434bda0` is the system-contract function of
  RE-011-node115-evm-function-ownership. So the plain revm path is the one the node runs for its own HyperCore-to-EVM
  system calls, and the inspector path `0x433e7a0` the one the block builders reach through a GOT slot. The owners table
  rows of the callers (assets, abci, evm, one `sysroot:std`) are leads and are not changed here.

## Unknowns

- The concrete `EvmTr`/database type parameters of both revm instantiations, and the callers of `0x4345480`
  (all unregistered). These decide the harness needed for a byte comparison.
- The `T`/`B` of the h2 client connection (`0x1604c90` caller chain) and of the hyper server service.

## Reproduce

```
python3 -B research/work-items/RE-002-i11389-revm-h2-lead-owners/owners.py --check
python3 tools/run_tests.py --only tests/test_i11389_revm_h2_lead_owners_115.py
```
