# RE-010 #3912 · Coin maps in perpDeploy

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6fabf2a8af0. Static interpretation of #115 instructions only.

## What does the signed body reader accept?

Starting from the [18 identifiers](../RE-010-i3912-hip3-deploy-names-115/),
[forms.py](forms.py) supplies seven map payloads to 0x38d96c0. Both a
MessagePack map and a sequence of key/value pairs become a sequence
sorted by coin in the compact and named writers. The first discrepancy
with the previous Rust reader was a map of Z and A to nil caps. Both
writers put A first. Repeated keys fail even with identical values or a
text key followed by its binary spelling. Coin bytes must be UTF-8.
Malformed pairs, including arrays of one or three items, fail.

| Index | Name | Accepted | Error 0xc0 | Value at the reader |
| ---: | --- | ---: | ---: | --- |
| 6 | setMarginTableIds | 23 | 48 | nonzero u32 |
| 7 | setOpenInterestCaps | 51 | 54 | nil or unsigned value through u64::MAX |
| 8 | setFundingMultipliers | 33 | 38 | text or UTF-8 bytes |
| 9 | setFundingInterestRates | 33 | 38 | text or UTF-8 bytes |
| 10 | setFundingClamps | 33 | 38 | text or UTF-8 bytes |
| 12 | setMarginModes | 89 | 128 | mode text or a one-entry unit map |
| 13 | setDeployerFees | 65 | 118 | scale and growthMode |

The fee value accepts a two-item array or a field map in either order.
It skips extra fields and rejects missing or duplicate required fields.
Scale accepts UTF-8 bytes. Growth mode requires a boolean. The funding
readers preserve even empty text. Any numeric validation downstream of
deserialization remains outside this result.

## Comparison and limits

The [789 synthetic inputs](forms.tsv) include 327 successes and 462
rejections. The [written-body harness](../RE-010-i3912-written-action-bodies/verify.py)
checks the compact writer 0x36c5720, the named writer and a second read
of the compact body. [SignedBody](../../../src/action-wire/src/user/body.rs)
uses the same key and container rules for all seven variants. The
[Rust test](../../../src/action-wire/tests/written_bodies_115.rs)
checks both outputs and rejections. This result covers the wire forms
tested here. It leaves nested oracle updates, large collection limits,
downstream application, helper identity and full linking open.
No additional machine code or gate credit.

~~~sh
p=research/work-items/RE-010-i3912-perp-deploy-maps-115
python3 -B "$p/forms.py" | diff - "$p/offline.log"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline
~~~
