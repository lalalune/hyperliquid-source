# Node #115 compact Locus scalar root rows

This MIT crate projects four fields from a complete `0x42c8`-byte compact
Exchange/Locus image into their established #115 ABCI reduction rows. It is a
standalone bounded component; it does not edit or replace the shared root
integration.

| Locus child | Field | Compact offset | Reduction preimage |
| --- | --- | --- | --- |
| 5 | `chn` | `+0xb9a` | One byte: Local 0, Sandbox 1, Testnet 2, Mainnet 3 |
| 6 | `pdl` | `+0xb98` | One boolean byte |
| 13.0 | `hcm` | `+0xb99` | Tag widened to LE64: disabled 0, reduceOnly 1, enabled 2 |
| 14 | `pmu` | `+0xb90` | Original unsigned LE64 |

The `hcm` zero value still produces child 13 with child 0; it is not an
omitted/default hole. `chn` and `pdl` are deliberately not widened to qwords.

`LocusScalars::from_compact` rejects a short or overlong image and invalid
`chn`, `pdl`, or `hcm` tags. Those are fail-closed fixture-admission checks;
the native raw visitors assume valid Rust values and are not claimed to be
memory validators. `root_rows` returns only four Locus children. It does not
return a full Locus slot, Exchange state root, authenticated checkpoint, or
validated synchronization result.

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Binary anchors and the independent Python oracle are recorded in
`research/work-items/RE-009-i11359-locus-scalar-root`.

Offline validation with Rust 1.95.0:

```sh
CARGO_NET_OFFLINE=true cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-locus-scalar-root/Cargo.toml
python3 -B research/work-items/RE-009-i11359-locus-scalar-root/verify.py
```

No captured executable, live node traffic, chain action, signing, key, or paid
sync is used. No component acceptance gate is changed.
