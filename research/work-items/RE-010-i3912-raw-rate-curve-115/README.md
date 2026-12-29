# RE-010 #3912 · RawRateCurve on the SetBole reserve path

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b8c35295f10. Static ELF and offline compiler objects only.

## What ties these bodies to the action?

The [reserve variant](../../../src/node115-alt-trading-action-deserialize/src/vote_global.rs)
holds the optional curve in y. The [action record](../../../src/action-wire/src/user/nested/global.rs)
uses four string fields. The [ownership review](../RE-001-node115-ownership-rules/answers-round-3.tsv)
rates the 23 moves R1, probable. The [exchange inventory](../RE-010-node115-exchange-binary-inventory/inventory.tsv)
already assigns its 21 copies to action-wire. The remaining two are
JSON option readers previously assigned to vendored crates.

[The replay](verify.py) checks literal references, table contents,
instruction operands and complete placed bodies. Five serializers use
min_rate, max_rate, kink_rate, kink_utilization in that order. Six
writers already assigned to action-wire independently confirm that
order. At 0x23cc770, 0x4494570 and 0x537e250 the compiler forms max_rate
by adding 0x9f800 to the little-endian min_rate constant. It appends
the final e of kink_rate with a separate byte store. These six add no
credit.

| Path | Direct evidence |
| --- | --- |
| JSON option | 0x22a8690 calls 0x1e889a0 and 0x4519bc0 calls 0x4020700 at operand +272 |
| MessagePack | 0x19faf80, 0x3219cf0 and 0x4a2a930 call 0x18279b0, 0x2fac290 and 0x47ff9f0 respectively at operand +0xdef |
| Buffered | Five readers reference all four keys and two adjacent jump tables with 15 and 5 slots |
| Diagnostics | The two JSON visitors and five buffered readers point through method slot +24 to 0x24208c0, 0x44dc570 or 0x53d5950, each referencing struct RawRateCurve |

## Compiler results and controls

Two clean [trading-state builds](../RE-001-i3914-reader-operands-115/build.py)
using Rust 1.95.0 ThinLTO and serde_json 1.0.152 reproduce the
[object records](objects.json.xz) with the same symbol and CIE distance
normalization as the [selector extractor](../RE-010-i3912-validator-signer-parents-115/).
Both 437-byte wrappers pass a 12-byte type name and four fields.
The superseded 0x22a8690 candidate has 4 and 2 at +261 and +267.
The [earlier correction](../RE-002-node115-rmp-action-result-readers/)
preserved this negative result. The verifier rejects a first-two-key
exchange for each wrapper.

Of six wrapper function operands, both overflow destinations and the
5,387-byte visitor agree on extent, fixed code and unwind. The same
compiler visitor differs in length from the 5,469-byte second target.
Each visitor is separately checked against its own original compiler
record. The two error helpers are 207 bytes in the new build and 71
in the node. These differences remain open.

Across 23 functions, the original records give 69,971 fixed bytes and
1,382 four-byte operands. Placement at the observed destinations
reproduces 75,499 bytes. All 23 unwind records match. Code and unwind
comparisons use no masks. The log records all 100 jump slots in the
aggregate. Changing any one placed field fails. The two wrappers add
874 fully placed bytes to the component. The 21 other bodies already
had equal bytes. Complete helper identity, independent link layout and
whole-program equivalence remain open. No gate changes.

## Replay from the repository root

~~~sh
p=research/work-items/RE-010-i3912-raw-rate-curve-115
build=research/work-items/RE-001-i3914-reader-operands-115/build.py
python3 -B "$p/verify.py" | diff - "$p/offline.log"
d=$(mktemp -d work/curve.XXXXXXXX)
export CARGO_BUILD_JOBS=3
python3 -B "$build" "$d/one" trading-state
python3 -B "$build" "$d/two" trading-state
python3 -B "$p/verify.py" "$d/one" "$d/two" | diff - "$p/offline.log"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
~~~
