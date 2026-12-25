# RE-011 · drop glue of jsonrpsee `Response<T>` shared by the evm-rpc method responses (#3922)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically and never executed.

## Result

One uncompared `.text` FDE now has a same-length compiled comparison window, equal outside relocation
fields: `0x2310d60`, 197 B (170 B raw-equal), compiled as
`drop_in_place::<jsonrpsee_types::response::Response<u64>>` (jsonrpsee 0.26.1).

In the node it has 75 direct call sites in 16 functions at `0x22cffa0..0x22d84e0`: 14 of 2,500 to
2,685 B, the size of the evm-rpc `MethodResponse::response::<T>` instances, and two of 432 and 376 B. The bodies of `Response<T>` drops are
equal for every `T` that needs no drop of its own, so the `u64` payload is the harness instance only; the
node's `T` is not proven. Attribution: `dependency = "rust-core"` (drop glue of an upstream type),
`component = "evm-rpc"` (all callers). No first-party credit, no gate change.

## What the build shows (observation)

* Harness: the `RE-011-i3922-forwarder-module-new` harness (jsonrpsee 0.26.1, hyper 0.14.16 fork, base
  HttpClient, evmrpc stand-in crate) with one change: `[profile.release.package.evmrpc] codegen-units = 1`
  instead of 9. `harness/setup.sh` unpacks hyper 0.14.16 from the cargo cache and applies the
  `RE-002-i3929-p01-hyper-fork-client` fork patch, as that packet's verify.py does.
* Control: with 9 units for `evmrpc` the window is not produced (offline.log). A scratch sweep found it
  with 1 unit; other unit counts were not checked cleanly (stale objects), so only 1 and 9 are claimed.
* Reference status: 1 callee equal (`drop_in_place` of the http `Extensions` map at `0x2a030a0`); the 5
  jemalloc calls and one data reference are not in the build objects.

## Reproduce

    bash research/work-items/RE-011-i3922-jsonrpsee-response-drop/harness/setup.sh
    cd research/work-items/RE-011-i3922-jsonrpsee-response-drop/harness
    CARGO_TARGET_DIR=$TGT RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline
    cd .. && python3 match.py --generate $TGT/release/deps --packet .
    python3 match.py --packet .
    python3 tools/register_census_delta.py research/work-items/RE-011-i3922-jsonrpsee-response-drop

`match.py` is the `RE-011-i3922-forwarder-timeout-poll` matcher. All numbers are in [offline.log](offline.log).
