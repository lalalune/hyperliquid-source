# RE-002 #11389 · alloy Header writer with inlined Vec reserve, 4 codegen units

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Credit: dependency `vendored-crates` (alloy-consensus 2.1.1),
component `foundation` as in the parent packet. No gate change.

## Observations

- FDEs 0x22da880..0x22daefd and 0x5adfd60..0x5ae03dd, 1661 bytes each, same code
  apart from displacements. The part list labelled both "batch runner parallel code"
  (address neighbourhood); that label is wrong.
- Each has one caller, a call inside an already registered rmp-serde `collect_seq`
  window of [the alloy-serde packet](../RE-002-node115-deps-wave-alloy-serde/)
  (0x225fcbb in 0x225fa60, 0x5274b5b in 0x5274900).
- Each calls 14 out-of-line rmp `Compound::serialize_field` instances (one of them
  twice, one four times), `FixedBytes::serialize` five times, `rmp::encode::write_str` twice and
  the alloc reserve helper six times. The Vec reserve of the writer is inlined.

## Reconstruction

[build.sh](build.sh) builds the unchanged harness of the parent packet with 4 codegen
units (the parent packet built 64, 8 and 16 units with all features and 4 units with
`pack-slice` only). With this setting the build contains
`<alloy_consensus::Header as Serialize>::serialize` in the shape above.
[census.py](census.py) reuses the selection, relocation masks, first-party location
check and comparison of the parent census, limited to the two FDEs.

| FDE | Bytes | Four-byte relocation fields | Raw equal | Equal outside fields |
|---|---:|---:|---:|---:|
| 0x22da880 | 1661 | 43 | 1522 | 1489/1489 |
| 0x5adfd60 | 1661 | 43 | 1507 | 1489/1489 |

Two fresh builds give identical bodies. Control: the 8-codegen-unit setting of the
parent packet gives no body that qualifies for either FDE. Commands and outputs:
[offline.log](offline.log).

## Inferences and limits

- A match fixes the code of one instantiation, not the concrete writer type of the
  caller; the same body may come from several writers with one layout.
- Relocation fields are masked and their destinations are not claimed.
- Not reproduced here: the 307-byte `serialize_field::<Option<B256>>` for the rmp
  `FallibleWriter` (0x233b3d0, 0x43cbed0, 0x5b6c640, each called four times from the
  Header writers 0x22daf00, 0x432b250, 0x5ae0e20). In these harness builds that
  instance is inlined into a larger Header writer; no window is claimed for it.

## Reproduce

```sh
p=research/work-items/RE-002-i11389-alloy-header-owned-writer
bash $p/build.sh work/hwa && bash $p/build.sh work/hwb
python3 $p/census.py --write work/hwa work/hwb
python3 $p/census.py
python3 tests/test_alloy_header_owned_writer_115.py
```
