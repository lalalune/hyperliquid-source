# RE-015 · Project perpetual category rows from node #115 registry data

The source reconstruction recognized the request name and had perpetual-market metadata types. It had no category projection. The new assets API joins supplied per-DEX annotations to the corresponding perpetual universe, resolves coin names and returns the ordered two-string rows used by the public response. It does not route an empty default into HTTP or claim to import the node's annotation state.

Target Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. Coordinates are linked ELF virtual addresses. Raw instruction bytes and Capstone 5.0.7 Intel disassembly are in [instructions.json](instructions.json). The verifier uses Python's standard library and the repository's ELF readers.

## Request, registry data and wire output

| Boundary | Observed behavior |
| --- | --- |
| Request → callback | Request table index 44 selects the literal `perpCategories` at `0x273c7fe`. The matching poller index at `0x2973988` enters `0x2975b16` and binds `0x2980380`, then `0x297a730`, through the two recorded vtable slots. The dispatcher assigns successful result tag 46 at `0x2974812`. |
| Reader → per-DEX input | The lock path reads the expanded state through owner `+0xb00` and calls `0x2cf9fd0`. That reader pairs the 512-byte vector at `+0x4638` with the 1,296-byte vector at `+0x1338`, using the shorter count if the lengths differ. The collector invokes the row iterator at `0x22b45c0`. |
| Asset and category ownership | In the selected per-DEX iterator, the descriptor at DEX row `+0x1e0` leads to 120-byte entries. Its key qword is the encoded asset ID. The paired clearinghouse row supplies the perpetual metadata view. The iterator splits the asset by 10,000, compares the quotient with the metadata PDI and checks its local index against the universe length. The 32-byte universe entry supplies the name. The selected failed lookup makes an empty name. The string descriptor immediately following the annotation key supplies the second string. The two descriptors become one 48-byte row at `0x22b4c62..0x22b4c79`. |
| Sort and reduction | For up to 20 raw rows, `0x26d25e0` compares the first string using `memcmp` and prefix length. It moves a row only when that string is strictly smaller. `0x231ab80` compares equal-length keys using `bcmp`, swaps in the later equal row and drops the earlier one. The large sort call is separate. Lexical order is an inference from its shared first-string comparison, while a conflicting equal-name tie across that larger path remains unresolved. |
| Wire projection | Response tag 46 selects index 44 at `0x2f00c52`. It dispatches through `0x2ef9940` to `0x2eb5140`, where the outer array is emitted before its row count is checked. Each selected row becomes an array of two quoted strings, loaded from offsets `+0` and `+0x18` and separately escaped. |

The [official response example](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/info-endpoint/perpetuals#retrieve-perp-categories) corroborates the coin/category order. The [DEX registry inventory](../RE-007-node115-dex-registry-closure/README.md) records the reader as a zipped scan. This work connects that reader to the request, the typed market-name projection and its stable small-sort reduction.

The API takes already-paired DEX inputs in registry order and ordered annotation maps keyed by asset ID. No snapshot reader or mutation path is introduced. As a local API policy, conflicting duplicate names on inputs above 20 raw rows return a typed error. For unique names and repeated names whose categories agree, the output is independent of tie order. The native byte container, allocation paths, scheduling and large-sort tie order remain out of scope. The native binary was inspected statically.

## Offline reproduction

```sh
python3 -B research/work-items/RE-015-node115-perp-category-projection/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/node115-assets/Cargo.toml
cargo +1.95.0 test --locked --offline --release --manifest-path src/node115-assets/Cargo.toml
```

The Rust component reproduces the four documented response rows from supplied typed market and annotation data, arranged out of lexical order and across two DEXs. Other tests distinguish PDI mismatch and local-index miss, empty name and category behavior, the last equal-name survivor, unannotated entries, and the scoped large-sort limitation. The native replay matches selected bytes and rejects a one-byte corruption in every validated range. See [offline-log.txt](offline-log.txt) for the observed outcomes.
