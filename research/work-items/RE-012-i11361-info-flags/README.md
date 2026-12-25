# RE-012 · #11361 and #3921 · Info request flags

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All observations use static ELF reads or offline Rust tests.
No captured executable, socket, chain operation or snapshot writer ran.

On `c6bc81c9bb602ca6283437b4cc7e655d55d01832`, the local router
admitted a null debug flag, a missing height flag, null L4 details and
a repeated coin. Each read returned 200 to the synthetic peer. The
typed request decoder refused all four. The parser and fixture paths
were unchanged at integration base `2c38e78ebf944e21230b65028115e5cf6d2c004b`.

## Native results

`flags.py` reads five request arms via the signed table at `0x5f46ac`.
It reuses the [DEX packet's](../RE-012-i11361-info-dex-defaults/)
dispatch and Serde Content layout and interprets the visitors with
synthetic maps. The top-level results use offset +8 for the two spot
flags and +16 for the two settlement flags.

| Scope | Field | Omitted | Null |
| --- | --- | --- | --- |
| spotMeta | includeDebugDetails | false | type error |
| spotClearinghouseState | ignorePortfolioMargin | false | type error |
| settledOutcome and settledQuestion | only_use_db | false | type error |
| fileSnapshot | includeHeightInOutput | missing field | type error |
| l4Snapshots | includeUsers and includeTriggerOrders | missing field | type error |
| l4Snapshots | includeL4Details | false | type error |
| l4Snapshots | coin | None | None |

The `fileSnapshot` visitor at `0x1fb58f0` selects the nested tag through
`0x1fd6d40`. The referrer arm reaches `0x1fd1cd0` and the L4 arm
`0x1fba100`. The L4 result has coin storage at +24, flags at +48,
+49 and +50, and the outer height flag at +56. The checker reads the
actual missing or duplicate field names passed to `0x2e31fb0`.
Repeating any of the four declared L4 members fails, even when the
first coin value is null. The three one-bit branch mutations following
`0x1fba745`, `0x1fba8da` and `0x1fba878` turn valid booleans into
type errors. `visitors.log` records 59 unmodified trials and these
three controls. Twelve of them repeat a top-level flag: each of the four
visitors refuses the second one with `duplicate field`, also when both
values are equal.

The interpreter checks the bcmp relocation and compares the referenced
bytes. One bounded synthetic allocation serves the nested tag's map.
Deallocation, drops and the error constructors are stubbed. The
[body refusal evidence](../RE-012-i3929-info-request-body/) connects the
data error to 422. JSON tokenization, the native allocator, error formatting,
snapshot contents and native file effects are outside this experiment.

## Implementation and replay

`src/info-api/src/handler.rs` now distinguishes required and defaulted
flags and checks the nested coin before the peer gate. The tests in
`src/info-api/src/router.rs`, `handler_and_variants.rs` and
`extended_variants_and_router.rs` exercise the gate and the 55-variant
matrix with the required height flag. `reply_bytes_115.rs` keeps both
valid debug responses and tests null alongside the other invalid type.
`src/hl-node/tests/info_flags_115.rs` checks the typed reader, in-memory
router and budget charge. `tests.log` preserves its before and after runs.

From the repository root with Python 3.12 and Rust 1.95.0, run these
checks. The filter skips the socket test.

```sh
p=research/work-items/RE-012-i11361-info-flags
python3 -B "$p/flags.py" | diff -u "$p/visitors.log" -
sha256sum -c "$p/MANIFEST.sha256"
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test info_flags_115
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test info_dex_defaults_115 --test info_address_115 --test web_data_address_115 --test info_request -- --skip a_refused_request_gets_the_status_and_text_of_node_115
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml
```
