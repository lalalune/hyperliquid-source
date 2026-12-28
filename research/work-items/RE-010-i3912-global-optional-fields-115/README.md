# RE-010 #3912 · Optional fields in global votes H, HH and QQ

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 33e35a445ec. The [offline replay](replay.py) uses synthetic native
records and the existing instruction model. The captured binary was
read as data and never launched.

## Evidence

Change types: non-ui

Proof of change: [global.rs](../../../src/action-wire/src/user/nested/global.rs)
required values in five slots which the node encodes as nil when absent.
The existing [fixtures](../RE-005-node115-global-votes/votes.py) only
exercised the present values of those slots. The new cases vary the
following bytes following the native Action word. Offsets are decimal.

| Word and key | Jump target | Native bytes in order | Combinations | Rejected before |
| --- | --- | --- | ---: | ---: |
| 52 H | 0x28edb97 | 100 p, 101 a, 102 w, 103 s | 54 | 30 |
| 100 HH | 0x28ec549 | 64 m | 4 | 1 |
| 107 QQ | 0x28ee5f0 | 160 e, 161 a | 9 | 5 |

The serializer dispatch at 0x28ebdf0 uses signed entries in table
0x5fc954 at word minus 20. The H calls at 0x28bc285 and 0x28bc2a1
pass the addresses of a and w to 0x293de20. It tests for 2 and
writes 0xc0 at 0x293de82 or forwards a present flag to 0x226aa10.
Byte 100 selects p, which is still required. The exploratory value
2 at +100 produced false in the model. This is outside the valid
native bool domain and was excluded. H.s was already optional.

For HH.m the comparison at 0x25c639e selects buffered absence for
3, preserving e, x and d for 0 through 2. QQ.e tests for 2 at
0x28df29b and calls 0x226a420 or 0x226aa10. QQ.a uses the same
helper as H at call site 0x28df32d. [fields.tsv](fields.tsv)
retains native bytes in the order above and both raw outputs.
The replay checks which branches ran and verifies identical results
under both data flags. Each optional slot remains explicit.

Test results: The [tests](../../../src/action-wire/tests/global_votes.rs)
check all 67 field combinations, both struct modes and 6 malformed
inputs. All 122 action-wire tests passed. The exchange tests compiled
with existing warnings. No new body, ownership or identity gate claim.
Whether the captured reader accepts noncanonical inputs is untested.

Runtime logs: [offline.log](offline.log) records the initial 36 failures,
the passing run after the type changes and the expanded suite results.

## Reproduction from repository root

```sh
p=research/work-items/RE-010-i3912-global-optional-fields-115
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline -j2
cargo +1.95.0 check --manifest-path src/exchange/Cargo.toml --locked --offline --tests
```
