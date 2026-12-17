# RE-002 (#3929): tokio task::raw vtable thunks, lower half of node #115 .text

Status: **180 new relocation-qualified windows, 900 B** (5-byte FDEs), all below the .text midpoint
0x3c04e80. Component `foundation`, dependency `vendored-crates` (tokio). This is dependency code,
not first-party credit. Every number below is in `offline.log` or `census.json`.

| raw function | windows | vtable slot |
| --- | ---: | ---: |
| `tokio::runtime::task::raw::poll` | 48 | 0 |
| `tokio::runtime::task::raw::try_read_output` | 48 | 3 |
| `tokio::runtime::task::raw::drop_join_handle_slow` | 50 | 4 |
| `tokio::runtime::task::raw::shutdown` | 34 | 6 |

## Observations

- In the rustc 1.95.0 ThinLTO rebuild of the committed `RE-002-i3929-http-h2-hyper-tls-census/harness`
  (tokio 1.53.1), each of the four raw functions is a 5-byte `e9 00 00 00 00` body whose only relocation is
  R_X86_64_PLT32 (addend -4) to `Harness<T,S>::<same method>` (22 thunks per name, one callee name each).
- Node #115 has 230 still-unregistered lower-half 5-byte FDEs of the form `e9 rel32`. For 180 of them the
  decoded destination is the exact start of an already registered window whose source symbol (label, or the
  evidence record `source_symbol`) is the same `Harness<T,S>::<method>` that the harness thunk calls.
- Each of the 180 thunks is referenced by exactly one R_X86_64_RELATIVE relocation, at the Vtable slot of
  its raw name. All 50 referencing vtables have RELATIVE pointers in slots 0..6 and none in slots 7..9
  (tokio trailer/scheduler/id offsets are constants).
- Rejected (in `census.json` stats): 11 destinations not registered, 39 destinations whose symbol is not a
  unique raw-thunk callee (for example `poll_read`/`poll_write` forwarders shared by several types, and
  `FnOnce::call_once`).

## Inference and limits

- The target thunks are the tokio raw functions for the task type of each vtable. The task type (`T`, `S`)
  is not identified here; it is the same unknown as for the registered Harness destination windows.
- Credit is relocation-qualified, not raw-equal beyond the opcode byte: the source displacement is the
  unrelocated zero field from the object file. No target displacement was written into a body.
- The destination windows were registered by other packets; this packet does not re-check their bodies.

## Reproduce

From the repository root:

```
(cd research/work-items/RE-002-i3929-http-h2-hyper-tls-census/harness && \
  CARGO_TARGET_DIR=/tmp/hb-http-h2-hyper-tls-census RUSTFLAGS="-C save-temps" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu)
python3 research/work-items/RE-002-i3929-tokio-raw-vtable-thunks/census.py --build hh \
  /tmp/hb-http-h2-hyper-tls-census/x86_64-unknown-linux-gnu/release/deps \
  research/work-items/RE-002-i3929-http-h2-hyper-tls-census/harness
python3 research/work-items/RE-002-i3929-tokio-raw-vtable-thunks/census.py --verify
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-tokio-raw-vtable-thunks
```

`census.py --verify` needs only the committed files and the target binary.
