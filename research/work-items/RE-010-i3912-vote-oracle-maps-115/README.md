# RE-010 #3912 · Global votes iii and ppp

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static disassembly and instruction interpretation only. The first local
Rust comparison at 0568940ceac returned Unsupported on the empty iii vote.

## Evidence

Change types: non-ui

Proof of change: [paths.py](paths.py) follows the selector table of
0x28ebdf0 from words 122 and 129 to the names iii and ppp. Both pass
vote +8 to the same map writer. In each of the three executor FDEs the
same pointer goes to 0x46c73f0 with the first clearinghouse from
0x446b3f0. A successful result passes the collected 32-byte map to
[0x38b7c70](../RE-010-node115-vote-asset-limit-changes/).
The [clearinghouse writer](../RE-002-i11389-p12-clearinghouse-rmp/)
places oracle at +0x148. Its [nested writer](../RE-001-node115-oracle-writers/)
gives the field names at 0x45a000 and 0x45a050. Their expansions are unknown.

| Word | Name | Arm in 0x28cd7a0 | Arm in 0x538cd30 | Arm in 0x5397b50 | Oracle field | House offset |
| --- | --- | --- | --- | --- | --- | --- |
| 122 | iii | 0x28cded7 | 0x538d45f | 0x539827f | pmpo | 0x278 |
| 129 | ppp | 0x28cd98d | 0x538cf1d | 0x5397d3d | pmep | 0x298 |

The 2,906-byte conversion takes the owned vote map, checks the 10,000
entry bound and consumes 48-byte name and optional text pairs. It checks
the name length before the lookup at 0x421a8b0. An absent value removes
that key. A present value goes through the 100-byte check, 0x43099f0,
then the precision lookup at 0x46c77eb and 0x421e9d0 with mode 2 and
6 minus size decimals. The [Rust handler](../../../src/exchange/src/global_actions/oracle_map.rs)
uses the existing parser and half-even scaler. It stages all changes.
For example, A=2,B=bad leaves A unchanged. An unknown Z with 101 bytes
of price text gives 0x68 before the length check of the price.

Test results: [maps.py](maps.py) uses the [vote harness](../RE-010-i3912-global-hl-only-perps-115/)
with the same allocation, comparison and panic hooks and a synthetic
four-market main DEX. The size decimals are 0, 2, 6 and 4. Each map
starts with two prices. For each of [98 cases](maps.tsv), the three
executors agree on the tag and both maps after return. Per executor
there are 50 successes, 12 unknown names, 8 length failures, 10 parse
failures and 18 invalid scaled prices. Four branch inversions each
change a result. [Both Rust container modes](../../../src/exchange/tests/global_oracle_maps_115.rs)
match all 196 comparisons. A dash alone means empty, and a dash after
an equals sign means removal. For the count probes Z is followed by
repeated A entries. Synthetic repeats and arbitrary order exercise the
selected handler after client admission. The [body reader](../RE-010-i3912-vote-body-order-115/)
refuses duplicate map keys on the wire.

Runtime logs: [offline.log](offline.log) includes the initial failure,
field bindings and final checks. Logical map pairs are compared by key.
No error text, tree storage equivalence, large successful conversion,
native panic equality, price consumers, checkpoint integration, live
execution or compiled identity is claimed. Missing main and invalid
metadata use the existing MissingMain and Unsupported errors. The
inventory assignment is probable based on the consumed action payload
and separate state update. No existing registry entry moves.
No gate changes.

## Replay

```sh
p=research/work-items/RE-010-i3912-vote-oracle-maps-115
python3 -B "$p/paths.py"
python3 -B "$p/maps.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline --test global_oracle_maps_115
```
