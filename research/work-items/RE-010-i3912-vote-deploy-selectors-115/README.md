# RE-010 #3912 · Vote and deployment enum readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 38c7ff6426a. Static observation and offline Rust builds only.

## What selects the gas auction changes?

Both [change enums](../../../src/node115-alt-trading-action-deserialize/src/vote_global.rs)
have D and E variants. Six buffered 781-byte readers remained ambiguous
in the [third ownership review](../RE-001-node115-ownership-rules/answers-round-3.tsv).
[The replay](verify.py) follows the calls from the enum visitors and
checks the names reached by the caller instructions.

| Selector | Visitor | Evidence in #115 |
| --- | --- | --- |
| 0x1f9f490 | 0x2870190 | GasAuctionChangeParams at 0x5ff912 |
| 0x394baf0 | 0x46849b0 | GasAuctionChangeParams at 0x7db576 |
| 0x567e280 | 0x534f5c0 | GasAuctionChangeParams at 0x925050 |
| 0x1fac230 | 0x28859b0 | 0x2876d10 names GossipPriorityGasAuctionChange and calls 0x1fff4f0 |
| 0x394abd0 | 0x4692da0 | 0x468b770 names GossipPriorityGasAuctionChange and calls 0x3975090 |
| 0x56826e0 | 0x535a5f0 | 0x5353f10 names GossipPriorityGasAuctionChange and calls 0x569fe30 |

In each of the last three rows, the intermediate reader calls the
visitor at +0x1bc. JSON shares the VariantAccess bodies. Both 0x28f9ab0
and 0x28e03e0 call 0x1deb540. Both 0x46c6460 and 0x46b2f80 call
0x3f7cd50. The UnitVariantAccess bodies have separate callers.

## Which bodies were compared?

| Type | Ordered names | Bodies | Bytes |
| --- | --- | ---: | ---: |
| GasAuctionName | H, R, S | 9 | 6,089 |
| SetGossipPriority | G, P | 9 | 5,707 |
| ValidatorL1VoteAction | D, Q, C, P, G, O, E | 9 | 5,680 |
| SignatureTrackerName | d, v, l, a | 9 | 5,575 |
| GasAuctionChange | D, E | 7 | 4,881 |
| GossipPriorityGasAuctionChange | D, E | 7 | 4,881 |
| Both change enums | D, E | 2 | 826 |
| Hip3StarOperation | proxy, setOracle | 5 | 4,246 |
| SetUsdcEvmContract | l, L, i, d, b, o | 6 | 3,026 |

These 63 R1 records move from vendored crates into action-wire.
The review rated SetGossipPriority strong and the others probable.
The [log](offline.log) reports each selector, a direct caller, length,
field count and helper results. The 37 buffered selectors include 29
with two visit_bytes calls to one target apiece. The other eight
reference the name array four times. The last section repeats the
26 JSON bodies with SliceRead. Both reader types produce the same bytes.

## Comparison and limits

[build.sh](build.sh) uses Rust 1.95.0 ThinLTO, serde 1.0.229 and
serde_json 1.0.152 with remapped paths. It rebuilds the buffered
census and all three JSON census families. Two builds reproduce
[the records](objects.json.xz) after the [earlier extractor's](../RE-010-i3912-validator-signer-parents-115/)
build-local symbol and CIE distance normalization. The verifier checks
the original code hashes, relocation layouts, ordered arrays and
call instructions against #115.

35,359 fixed bytes and 1,388 four-byte fields reproduce all 40,911
bytes after placement. The code and unwind checks use no masks.
The verifier checks 1,390 jump slots, 125 method references, 45 offsets
into jump tables and 20 string suffixes. Every single-addend change and
every first-two-name exchange fails. Ten bodies previously had equal
bytes and 53 had outstanding fields. Prior candidates remain recorded.

Of 868 function operands, 673 match on extent, fixed code and unwind.
Another 143 refer to allocation and unwinding. The 52 parse_str and
peek_error references reach helpers with different lengths. Full helper
equality, actual JSON input type and independent link layout remain
open. No gate changes.

## Replay from the repository root

~~~sh
p=research/work-items/RE-010-i3912-vote-deploy-selectors-115
python3 -B "$p/verify.py" | diff - "$p/offline.log"
d=$(mktemp -d work/vote-selectors.XXXXXXXX)
bash "$p/build.sh" "$d/one"
bash "$p/build.sh" "$d/two"
python3 -B "$p/verify.py" "$d/one" "$d/two" | diff - "$p/offline.log"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
~~~
