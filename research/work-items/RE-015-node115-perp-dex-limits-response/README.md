# RE-015: Node #115 `perpDexLimits` null and object responses


Input: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked ELF virtual addresses. The verifier checks the selected
instructions on actual decoded boundaries within indexed FDEs, as well as the
request-name descriptor, both relative jump table entries, the HTTP caller's
relocated poll/response targets and exact JSON literals. It checks negative
controls for instructions, table rows and literals. The evidence is static.
No captured binary execution, HTTP requests or chain actions were performed.

Base revision: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

The reconstructed handler sends the generic info status object for
`perpDexLimits`. The target writes HTTP 200 with a JSON body of either
`null` or a four-field limits object. The native object has three quoted
decimal values and a sequence of coin/cap entries. The branch owns a
different response type from `perpDexs`, which returns registry metadata
rows.

The `perpDexLimits` request descriptor is index 32. Its selector enters
`0x2976623` through `0x600060[32]` and takes the poll continuation at
`0x29743e3`. Ready result variant `0x1a2` becomes HTTP response tag 38
at `0x29754b4`. The HTTP caller at `0x2e404cb` dispatches it via
`0x2f00c30` and table `0x642598[38-2]`, which selects `0x2f00d72` and
then `0x2ef6430`.

The body builder compares the first word of the payload to
`0x8000000000000001`. Equality writes the four bytes `null`, otherwise
it calls `0x2f15410`. The success path sets status 200. The object writer
emits `totalOiCap`, `oiSzCapPerPerp`, `maxTransferNtl` and `coinToOiCap`
in that order. Its scalar fields at offsets `0x20`, `0x28`, and `0x30`
use the same helper `0x2ebfd30`, which tail-jumps to `0x2edf980`. This
loads binary64, calls the existing number formatter and emits its result
between quote bytes.

The fourth field has its own writer `0x2ebbe50`, which reaches
`0x2eb3470`. This writes array brackets, including the empty sequence path.
For populated entries it writes a bracketed pair with a quoted string and
the same scalar formatting call. Both supported iterator shapes share
the second value and closing-bracket path. Thus the empty entry sequence
is `[]` and a nonempty sequence uses the shape `[["COIN","123.0"]]`
with values supplied by the response payload. The example describes the
wire shape, with no claim about a current deployment's configured limits.

The registry lookup, construction of the absent/present payload and
formatter internals are outside this packet. The reconstructed handler
does not yet expose a target-proven projection that can supply those
payloads. This records the native response boundary with no fabricated
live settings.

```sh
python3 research/work-items/RE-015-node115-perp-dex-limits-response/verify.py
```

## Prior evidence and affected source

- [Reconstructed HTTP dispatch at the base revision](https://github.com/lalalune/hyperliquid-source/blob/e1a6cc9d0d4ea8036c929ef5d640857e99dff502/src/hl-node/src/http_server.rs#L331)
- [Existing Wave 3 field anchor census](../RE-001-node115-first-party-serialize-wave3-census/records.json)
- [Existing Info API request-descriptor inventory](../RE-015-node115-info-api-closure/records.json)
- [#1034 node #94 limit votes](https://github.com/lalalune/hyperliquid-source/pull/1034)
- [#3361 persisted per-DEX state codec](https://github.com/lalalune/hyperliquid-source/pull/3361)

All-state GitHub searches for `perpDexLimits`, `PerpDexLimitsApi`,
`coinToOiCap`, `2f15410`, `2ef6430` and alternate limits terminology
found no prior HTTP result work on this question. The older vote packet
and persisted state codec concern different state paths.
