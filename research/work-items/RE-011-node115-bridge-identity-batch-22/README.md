# RE-011 · #3917 · Two-rule vote quorum check

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Each voted value stores ordinary voters and hard voters. The hard voter type,
`hard_quorum_policy::NoVoter`, has no values
([batch 20](../RE-011-node115-bridge-identity-batch-20/)). How do the two
trackers decide that a value has enough votes?

## Result

| VA | Role | Bytes | Outside RELA fields | Raw equal |
| --- | --- | ---: | ---: | ---: |
| 0x3686d90 | quorum check over signatures | 554 | 522/522 | 528 |
| 0x36872c0 | quorum check over votes | 529 | 497/497 | 503 |
| 0x37c6450 | next hard voter with a signature | 316 | 292/292 | 292 |
| 0x37c9b00 | next hard voter without a value | 276 | 252/252 | 252 |
| 0x34affe0 | panic for a hard voter row | 19 | 11/11 | 11 |

[Voters::has_quorum](../../../src/bridge/src/hard_quorum.rs) compiles to both
checks. It collects the ordinary voters into a set and passes it, with the
epoch at +0x58, to the weighted check 0x36c7f70. Only if that passes does it
collect the hard voters. Their rule has no condition in the code, so the
weighted check alone decides. A hard voter row would panic in 0x34affe0.

[Four tests](../../../src/bridge/tests/quorum_rules.rs) use a hard voter type
with real values to show that the second rule can fail, and cover both map
forms.

## Verification and limits

- [verify.py](verify.py) follows every compiled call from the two checks. Each
  compiled symbol must stand for one target function. It also checks GOT
  slots, source locations and the full panic text. 30 omitted masks and 130
  changed bytes are rejected.
- Destinations were read from the target, not predicted, so the windows are
  relocation qualified. 120 relocation bytes stay masked.
- The build uses the default import limit and 8 codegen units. With 16 units
  only the checks and the panic match. The original unit count is unknown.
- The [probe](probe.rs) declares `NoVoter` itself, because the panic text
  gives its path without a crate. It also replaces 0x36c7f70 with a stand-in.
- The two set collectors 0x451e6e0 and 0x451d640 are not matched. They differ
  in one call, which the target makes through the GOT (423 bytes, here 422).
- Names other than `NoVoter` are inferred. The rest of the bridge denominator
  is outside this result. No gate changes.

## Offline replay

Rust 1.95.0. Nothing here is executed.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-22
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
```
