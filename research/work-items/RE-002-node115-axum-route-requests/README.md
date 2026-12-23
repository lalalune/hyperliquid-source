# RE-002 #11389 · Axum RouteFuture and HTTP request cleanup

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Neither the probe nor the captured executable ran.

| Complete text FDEs | Count | Compiler bytes equal | Linked bytes equal |
| --- | ---: | ---: | ---: |
| Axum RouteFuture | 1 | 441 / 488 | 488 / 488 |
| Option of HTTP Request | 8 | 512 / 632 | 632 / 632 |
| HTTP Request | 4 | 184 / 264 | 264 / 264 |

Two fresh Rust 1.95.0 builds emitted the same three sections as W20 and
the original HSE comparison. They match 1,137 bytes directly, including
1,092/1,092 literal bytes. All 73 fields have width four and addend −4.
Only the predicted displacements enter the placed pool, with zero further
masking or opcode changes. Preserve the earlier registry entries.

## Placement

All thirteen ranges are zeroed together after checking the ELF digest
and actual FDE boundaries. The wrapper callers were selected by prior
static exploration. The replay scans the observed caller shapes for a
request reference plus a Parts cleanup and repeated Body cleanup. Each
selected wrapper has one consistent pair. The 500-byte and 549-byte
callers agree where both occur. The public W5 probe independently gives
the exact compiler bytes and named call roles for each wrapper.
`records.json` identifies every field, caller, offset and binding.

There is an important negative. At `0x2dffa20`, two PathRouter callers
of 1,659 and 1,926 bytes reference a different pair from the 738-byte
caller. These are distinct instantiations in a shared caller. The
observed request uses the latter pair. Leave that wrapper out of the
result. A shared frame alone cannot establish a binding.

For the 488-byte cleanup at `0x2a981d0` the two PathRouter callers
agree on `0x2aafcc0` and `0x2ab0e90`. Require the same pair in
the concrete 66-byte request and 79-byte optional request witnesses.
The H1 dispatch call at `0x2aaacd0` +25, route and request calls at
`0x2a6b880` +631 and +905 and route and Body calls at `0x2b018e0`
+2004, +14448 and +14848 confirm the relationship. These are operand
offsets. Of four 239-byte response candidates, only `0x2aa1b50`
shares all three relevant helper destinations with the request Parts
drop, including its HeaderMap and Extensions cleanups. The fresh
compiler emits identical symbols for those paired calls in the
selected witness sections. Merged auxiliary copies can name other
aliases. Their bytes and relocation positions must still agree.
The four witnesses also supply the allocator, unwind and cleanup panic
references. The replay rejects all three alternative responses.

The W5 probe also emits 144, 422, 452 and 582-byte RouteFuture variants.
Its own Body cleanup variants differ from the 694-byte node helpers.
`verify_bodies.py` checks all nine linked Body destinations against
the separately archived 694-byte Hyper compiler section outside its 23
fields. Their internal placements remain outside the measured ranges.
Every literal and placed byte is corruption-tested. Every field is
individually omitted and separately shifted by eight as a control.

## Offline replay

Use Python 3.11 or newer with pyelftools. The committed W5 manifest
and lock pin Axum 0.6.20, Hyper 0.14.29, http 0.2.12, Tokio 1.54.1 and
tikv-jemallocator 0.6.0. W5 is a compiler witness. The original build
graph, application routes, helper internals and whole-node equality
remain unresolved. The existing W5 release dependencies can be reused
in place of the Cargo build. The replay invokes unmodified rustc with
ThinLTO, 16 codegen units, opt-level 3, overflow checks and object output.

```sh
w=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness/w5_http_h2_tokio_rpc
d=research/work-items/RE-002-node115-axum-route-requests
b=work/target/w20-unattributed-a/w5_http_h2_tokio_rpc
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$w/Cargo.toml" --target-dir "$b"
PYTHONPATH=tools python3 -B "$d/rebuild.py" "$b/release/deps"
PYTHONPATH=tools python3 -B "$d/verify_bodies.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
