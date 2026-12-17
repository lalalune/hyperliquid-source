# RE-002 #3929 · Serde decoders of information requests and remaining operations in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation; credit is `vendored-crates`, and
`rust-alloc` for nine collection functions. This continues
`RE-002-node115-deps-wave-operations`. Question: what shape do the node
information requests have, and which field types explain the operation
decoders that the previous packet left open?

## Evidence

Names and field lists come from the decoders' own "missing field" and
"struct variant ... with N elements" texts. The helper called for each field
gives its type. Confirmed by matching code:

- 41 struct variants of `NodeInfoRequest`, in the order used by
  `src/node115-info-request-value`.
- Deployment variants, `StarOperation` and `VoteGlobalAction` accept unknown
  fields. `SetBole`, `BridgeChange`, `AuctionSettings` and
  `ActivateOutcomeDeployerAction` reject them.
- A newtype used by one field is inlined; one used by several fields keeps its
  own function. This separates otherwise equal integer and string types.
- The `data` field of raw EVM transactions and of `SendToEvmWithData` reads a
  hex string, an array of bytes or raw bytes, like `alloy_primitives::Bytes`.
  The target holds two inlining forms of it. The `shared` feature of the probe
  selects the second.
- `ForceIncreaseEpochAction` wraps the new epoch twice.

Read from the target without a complete match: order grouping is converted
from `GroupingSerde`, and a priority rate above 100,000,000 is an error.

Field lists start from `src/action-wire`,
`src/node115-alt-trading-action-serialize` and
`src/node115-info-request-value`. Crates come from the repository's vendored
copies.

| Generic function | FDEs | Extent | Raw-equal |
|---|---:|---:|---:|
| `struct_variant` | 79 | 279,616 | 254,223 |
| `deserialize_struct` | 49 | 263,679 | 243,186 |
| `deserialize_any` | 57 | 161,055 | 149,860 |
| other serde_json 1.0.157 | 10 | 10,095 | 9,317 |
| `deserialize_seq` | 8 | 9,296 | 8,753 |
| other serde_core 1.0.229 | 25 | 8,054 | 7,280 |
| other alloc 1.95.0 | 9 | 4,632 | 4,582 |
| `deserialize_option` | 5 | 2,498 | 2,289 |
| other serde 1.0.229 | 3 | 2,300 | 2,102 |
| `next_element` | 5 | 1,545 | 1,353 |
| Total | 250 | 742,770 | 682,945 |

The 250 complete FDEs come from 148 compiled shapes, taken from five unit
counts without and two with the `shared` feature. All differences lie in
four-byte relocation fields. No destination is claimed. 384 further matches
carry only probe, derived, drop or sysroot symbols and are not credited. All
FDEs were unregistered when selected.

Inferences: the types are stand-ins. `LeverageLimit` and the `walk` module are
invented users that keep shared helpers out of line. The decimal parser and
the wire error payloads are invented too. Types whose decoder does not match
yet stay in the probe because they shape shared helpers; they earn nothing.
Crates keep their own licenses (serde, rmp-serde and serde_json are MIT or
Apache-2.0); the probe is MIT.

## Replay

Linux x86-64, Python 3.12.3, rustc and cargo 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-requests
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_deps_wave_requests_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean build sets to select identical records.
It skips extents registered by other packets, so later registrations can
shrink its output. Build results are in [offline.log](offline.log).

Open: relocation destinations, order and TWAP wires, templates, validator
profiles, multi-signature payloads and bridge validator sets. No component
gate changes.
