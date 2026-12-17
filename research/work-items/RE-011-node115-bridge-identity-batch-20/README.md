# RE-011 · #3917 · Vote tracker entry removal

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
When a withdrawal vote decides, the state step in
[batch 16](../RE-011-node115-bridge-identity-batch-16/) calls 0x3689fd0 and
0x36898b0 to clear two owner tables. What do they do and return?

## Result

| VA | Role | Bytes | Outside RELA fields | Raw equal |
| --- | --- | ---: | ---: | ---: |
| 0x3689fd0 | remove from the signature tracker | 1440 | 1364/1364 | 1376 |
| 0x36898b0 | remove from the vote tracker | 1813 | 1737/1737 | 1749 |
| 0x36d5a80 | release a signature entry | 204 | 184/184 | 186 |
| 0x36d42f0 | release a vote entry | 202 | 182/182 | 184 |

Both removals are one generic function,
[remove_entry](../../../src/bridge/src/hard_quorum.rs). An entry holds a
selected value, if any, and votes grouped by value. Each value has two voter
maps. The function removes the entry and returns the second map's voters for
the selected value. It then collects the same set again and discards it.

That second voter type has no values. The map iterator ends in a panic whose
text names it: ``attempted to instantiate uninhabited type
`hard_quorum_policy::NoVoter` ``. This also explains the UD2 at 0x368a500
and 0x3689f45, which an earlier
[packet](../RE-005-node115-bridge-request-mutation/withdrawal-selection/)
left open: a first row there cannot exist. The returned set is always empty,
and both call sites drop it.

[Four tests](../../../src/bridge/tests/hard_quorum.rs) use real voters to
cover the selected value, open entries, values without votes, a missing key
and the release order.

## Verification and limits

- [verify.py](verify.py) checks the call edges, every call, GOT slot and
  import, that each compiled symbol stands for one target function, and the
  panic text. 48 omitted masks and 116 changed bytes are rejected.
- Destinations were read from the target, not predicted, so all four windows
  are relocation qualified. 192 bytes stay open.
- The build lowers the ThinLTO import limit to 71. 74 also matches, 70 and
  75 do not. This is a model of the original build, not a recovered flag.
- The [probe](probe.rs) keeps the release of a tree map as a call, where the
  target calls 0x393cba0 and 0x393b100. With a bare `BTreeMap` the bodies
  have 1350 and 1718 bytes.
- The map removal it calls, 0x3ce4f30 and 0x3ce8580, is not matched yet. The
  state step also passes a count and a source location that neither body
  reads. Names other than `NoVoter` are inferred.
- The rest of the bridge denominator is outside this result. No gate
  changes.

## Offline replay

Rust 1.95.0. Nothing here is executed.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-20
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
```
