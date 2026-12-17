# RE-015 · Public spot metadata JSON in node #115

The source-built `/info` spotMeta handler included local `type`, `chain` and `height` fields. The target response writer emits an object with `universe` and `tokens`, in that order. The handler now uses the response writer and returns both arrays empty for the local engine, which does not import spot markets. The reusable writer accepts populated arrays supplied by a caller.

Target Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base source `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. Coordinates below are linked ELF virtual addresses. The instructions file records Capstone 5.0.7 x86-64 Intel disassembly and raw bytes. The replay only uses Python's standard library and the repository's ELF readers.

## Native evidence

| Boundary | Observation |
| --- | --- |
| Request binding | The request case at table index 4 in `0x273bf30` names `spotMeta` and `includeDebugDetails`. Its input tag is `0x8000000000000003`, also index 4 in the asynchronous request dispatcher `0x29738e0`. The handler at `0x2e4021a` polls that dispatcher through the vtable it selected. |
| Request to response | Its spotMeta arm `0x2975e67` passes the request flag to `0x297c660`, which saves the flag at callback offset `+0x2a`. The response poll through vtable `0x6442e10` returns to `0x2974081`. The selected success path reaches `0x2974d31`, sets response tag 7 at `0x2974d73` and writes the tag at `0x2975c0c`; the HTTP handler reads it back at `0x2e4021d` and transfers it to the response writer. |
| HTTP handler `0x2e404cb` | Its relative GOT entry `0x64e8930` points to response dispatcher `0x2f00c30`. Tag 7 uses selector 5 in table `0x642598` and enters `0x2f01170`. |
| Response object | Case call `0x2f01197` enters `0x2ef5c90`, which passes the supplied arrays to `0x2f190f0`. The latter writes the braces and invokes field writers for exactly `universe` then `tokens`. The second vector starts 24 bytes after the first. |
| Universe row | `0x2ec8ec0` invokes `0x2f18fa0` per element. The latter writes `tokens`, `name`, `index` and `isCanonical`, in order. `0x2ec3260` calls into `0x2f01d50`, which emits the two consecutive token identifiers through the unsigned number path. The base and quote naming follows the spot pair metadata layout. |
| Token row | `0x2ec4b50` invokes `0x2f18c00` per element. The key references identify `name`, `szDecimals`, `weiDecimals`, `index`, `tokenId`, `isCanonical`, `evmContract`, `fullName`, and `deployerTradingFeeShare`, followed by conditional `deployerLabel` and `debugDetails`. |
| Optional fields | The contract writer `0x2ec6c10` and the name writer `0x2ebb1b0` write `null` for absent values. The label field is skipped by the sentinel branch `0x2f18db5` before any key write. At `0x2f18de1`, tag 2 skips the debug field. The non-debug serializer always selects this field layout. |
| Token ID and contract | `0x2ec5830` passes 16 bytes to `0x2ede1b0`; `0x2ec45d0` passes 20. Both use bound helper `0x2eabb50`, its `0x` prefix and lowercase nibble table. A present contract goes to `0x2ee3e00`, which writes `address` and `evm_extra_wei_decimals`. The latter writer `0x2ec4900` extracts the sign from bit 7. |
| Fee share | `0x2ebfd30` tail-calls `0x2edf980`, which calls the common `0x44a61d0` decimal formatter and writes its output as a JSON string. The [delegator summary packet](../RE-015-node115-delegator-summary-json/README.md) qualifies that same decimal spelling. |

The [first-party serialization census](../RE-001-node115-first-party-serialize-wave2-census/records.json) identifies the outer field pair in one source-matching family. The [wave 3 census](../RE-001-node115-first-party-serialize-wave3-census/family_meta.json) records the four universe-row keys. This packet follows the HTTP response dispatch, records value writers and optional-field behavior, and supplies a callable Rust path. It does not reconstruct the native spot metadata importer, internal collection construction, debug-data production or the lookup of any of the supplied values.

## Reproduce

From the repository root on macOS arm64 or Linux with a materialized #115 input and Rust 1.95.0:

```sh
python3 -B research/work-items/RE-015-node115-spot-meta-response/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml
cargo +1.95.0 test --locked --offline --release --manifest-path src/info-api/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib spot_meta_without_imported_market_data_returns_the_wire_object
```

The static check reconciles the selected unwind ranges and tests a one-byte corruption in each range. The focused source-built handler test opens a clean temporary Local database and sends the normal spotMeta request through the in-process `/info` handler. Applying only that test to the base produces the old response and fails its exact-body assertion. The same test passes with the correction. The component test passes market and token arrays directly to the writer, including nullable fields, an omitted label, an explicitly empty label, text escaping, fixed-size hexadecimal values and a signed EVM decimal difference. The expected JSON is specified independently of the serializer. The existing source-built loopback integration test also passes after granting the test process permission to bind a localhost socket. The captured ELF was never executed.

The all-state checks found [#1674](https://github.com/lalalune/hyperliquid-source/pull/1674) on the older #94 persisted snapshot and [#7543](https://github.com/lalalune/hyperliquid-source/pull/7543) on spot price conversion. Searches for the public response, row schemas and writer address returned no overlapping change.
