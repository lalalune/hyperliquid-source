# RE-012 i3924: EVM RPC profiled-lock closures (4 windows, 3,498 B)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **evm-rpc**. Static analysis only; the node binary was never run.

## Result

`crate/` is a clean-room MIT crate built with rustc 1.95.0 (opt-level 3, overflow checks, thin LTO,
parking_lot =0.12.3, tokio =1.53.1, tikv-jemallocator =0.6.0, `--emit-relocs`). Four complete node FDEs equal
the rebuilt functions outside their relocation fields. `offline.log` is the raw output of two rebuilds and
the masked comparison, and `records.json` lists every relocation field and its destination.

| node FDE | bytes | rebuilt function | what it is |
|---|---|---|---|
| `0x2a35070` | 287 | `lock_touch` | profiled mutex at +0x2d0 timed around an empty body; samples one in 50 when the byte at +0x2c8 is set |
| `0x2a353d0` | 615 | `lock_select` | profiled mutex at +0 around `expensive_call_limiter` select (`0x175d250`), which returns an `Arc` of a tokio semaphore plus an `f64` |
| `0x2a366a0` | 1,298 | `read_15a0` | `ProfiledRwLock` `compute_read` reading the word at +0x15a0 of the state pointer at +0xb00 |
| `0x2a3eb60` | 1,298 | `read_39d8` | the same template reading +0x39d8 |

Callers (from xrefs): `0x2a35070` and `0x2a353d0` are called from registered lock scopes `0x29b30c0`, `0x29c15b0`
and `0x29cc120`; `0x2a3eb60` from the evm_rpc.rs:454 handlers `eth_latestBlockNumber` (`0x2a06710`) and
`eth_blockNumber` (`0x2a21c70`).

## What the source shows

- **Read template** (`ProfiledRwLock::compute_read`): enable byte at +0xb20 read first; `Instant::now`;
  shared lock on the parking_lot raw rwlock at +0x6a8; wait seconds with +inf replaced by 0; if the
  `Option<Tracking>` at +0x28 is `Some` (niche: nanos at +0x128 != 1e9), read start nanos from its origin,
  run the body, load the writer stamp at +0x118 (SeqCst) and compute the blocked-writer overlap
  `end.saturating_sub(max(start, writer)) / 1e9`; the guard is released in each arm, and the tracked arm
  goes through a helper that takes the guard by value (this keeps the node's separate unlock landing pad);
  then hold seconds, `sample_one_in(50)` when enabled and the byte at +0x6a0 is set, the recorder
  `0x4771f70(tracking, site, delay)` on a copied 24-byte site, and, above 3.0 s, the `STATIC_CONFIG` /
  `ARGUMENTS` slow-lock gate that wave14 (`RE-012-i3927-node-runtime-first-party-logic-wave14`) already matched.
- **Mutex template**: `lock_select` uses the measure / `Profile::finish_sample(true, sample_one_in, measured)`
  shape of `RE-012-node115-profiled-peers-snapshot`. `lock_touch` matches only with a variant that takes
  the sampling flag by reference and tests it directly (`compute_flagged`); with the `finish_sample` shape
  the flag test comes out inverted (`cmp 0/je` instead of `cmp 1/jne`) at every codegen-unit count tried
  (1 to 256). So the two mutex instances are reproduced by two helper shapes, and which source form the node
  actually used for the touch instance is not settled.
- Field layouts are stand-ins (`repr(C)` padding) sized from the node's offsets. The callees
  (`sample_one_in`, the limiter select, the recorder, `STATIC_CONFIG`) are stubs in `crate/dep`; only their
  relocation fields are compared, and `records.json` says which destinations are proven.

## Not covered

The other 18 closures of this cluster (`0x2a35640` to `0x2a3f6f0`) use the same read template with larger
bodies; `0x2a38440` (`deleg_get_user_state` flag) reaches 255/307 equal instructions and is not registered.

## Reproduce

```
python3 research/work-items/RE-012-i3924-evm-rpc-profiled-lock-closures/verify.py
python3 research/work-items/RE-012-i3924-evm-rpc-profiled-lock-closures/verify.py --build
```
