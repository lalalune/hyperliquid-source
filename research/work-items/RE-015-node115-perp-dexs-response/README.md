# RE-015: Node #115 `perpDexs` HTTP response envelope


Input: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. All addresses are linked ELF virtual addresses. The verifier checks the selected
instructions on actual decoded boundaries within indexed FDEs, as well as the
request-name descriptor, both relative jump table entries, the HTTP caller's
relocated poll/response targets and exact JSON literals. It checks negative
controls for instructions, table rows and literals. The evidence is static.
No captured binary execution, HTTP requests or chain actions were performed.


The reconstructed handler in `src/hl-node/src/http_server.rs` groups
`PerpDexs` with `Meta` and `AllPerpMetas` and emits an object with an
empty `universe` and `marginTables`. In the target the successful response
path writes an array of positional metadata records. Null records occupy
their original positions. An empty input vector produces `[]`.

The `perpDexs` descriptor is index 35 of the request names. The native
request future selects arm `0x29759c9` via table `0x600060[35]`. Its poll
continuation reaches `0x29745be` on completion and publishes tag 37
(`0x29745e6`, `0x2975c0c`). The HTTP caller at `0x2e404cb` dispatches
that tag via `0x2f00c30` and `0x642598[37-2]` to `0x2f00d56`, which
calls `0x2ef5530`. The latter calls `0x2eb4e10` to serialize the JSON
body and publishes status 200 on the successful branch.

The sequence writer uses stride `0x110`, writes the initial and closing
brackets on the zero-length path and separates records with commas. A first
word of `INT64_MIN` is selected by the overflow edge at `0x2eb4e4d`
for the first record and by the explicit comparison at `0x2eb4f1b` for
later records. Both edges write `null`, consuming one array slot. The other
branch calls `0x2f151b0`. Its successful field order is `name`, `fullName`,
`deployer`, `oracleUpdater`, `feeRecipient`, `assetToStreamingOiCap`,
`subDeployers`, `assetToFundingMultiplier`, `assetToFundingInterestRate`,
and `assetToFundingClamp`. The Wave 4 serializer census independently
records nine direct string references, with `subDeployers` reached through
the call to `0x2f16080` instead.

The registry-to-response projection and nested codecs are outside this
packet. The reconstructed handler does not yet expose a target-proven
projection that can supply these records, so this packet records the
response boundary without fabricating an empty live registry.

```sh
python3 research/work-items/RE-015-node115-perp-dexs-response/verify.py
```

Live GitHub all-state searches for `perpDexs`, `PerpDexMetaApi`, `subDeployers`,
`2f151b0`, `2eb4e10` and alternate metadata terminology located no prior
work for this HTTP response. #2629 addresses completed-prefix publication
in the upstream per-DEX row collector. The HTTP response work here starts
after those rows are produced. #3361 covers a persisted state codec.

## Prior evidence and affected source

- [Reconstructed HTTP dispatch at the base revision](https://github.com/lalalune/hyperliquid-source/blob/e1a6cc9d0d4ea8036c929ef5d640857e99dff502/src/hl-node/src/http_server.rs#L294)
- [Existing Wave 4 serializer census](../RE-001-node115-first-party-serialize-wave4-census/records.json)
- [Existing Info API request-descriptor inventory](../RE-015-node115-info-api-closure/records.json)
- [#2629 per-DEX collector publication](https://github.com/lalalune/hyperliquid-source/pull/2629)
- [#3361 persisted per-DEX state codec](https://github.com/lalalune/hyperliquid-source/pull/3361)

The extra `subDeployers` field is indirect. Its helper tests the compound
serializer state before writing the field. The other edge takes an error path.
No branch in this helper establishes a data-dependent omission rule.
