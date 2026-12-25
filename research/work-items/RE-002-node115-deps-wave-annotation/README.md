# RE-002 #3929 · Three more content decoders from the deps-wave-deployments probe

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation; credit is `vendored-crates`, as for
`RE-002-node115-deps-wave-deployments`, whose probe this packet reuses unchanged.

## Question

Does the existing probe of `RE-002-node115-deps-wave-deployments` also explain
uncompared #115 functions outside that packet's own scope.tsv?

## Observations

- [scan.py](scan.py) compared every same-length body of the probe's three builds,
  at 16, 8 and 2 codegen units, with all 2,230 FDEs that were uncompared on the
  vendored-crates part lists. Apart from 3-byte stubs, three functions are
  relocation-qualified, all in the 16- and 8-unit builds; see [offline.log](offline.log):

| #115 FDE | Bytes | Raw-equal | Expected-type text the function refers to |
|---|---:|---:|---|
| 0x3aca080 | 7,460 | 6,975 | `struct variant Hip3DeployAction::SetPerpAnnotation with 5 elements` |
| 0x5762a60 | 7,460 | 7,017 | `struct variant Hip3DeployAction::SetPerpAnnotation with 5 elements` |
| 0x574f810 | 6,668 | 6,265 | `struct variant SpotDeployAction::UserGenesis with 4 elements` |
| Total | 21,588 | 20,257 | |

- All three are `serde 1.0.229` `VariantDeserializer::struct_variant` instances.
  The two SetPerpAnnotation copies share one compiled body. That packet had
  already matched other SetPerpAnnotation bodies of 6,767 B and 7,620 B and
  UserGenesis bodies of 6,484 B and 6,457 B; these are further instances of
  the same derive that differ in what is inlined.
- Two separate builds give identical bodies: `census.py --write` with two build
  directories, see offline.log.

## Method

[census.py](census.py) is the census of `RE-002-node115-deps-wave-deployments` with
three changes: its own scope.tsv, the window id prefix
`node115-deps-wave-annotation-`, and `require(bool(objects))`, since the
current `tools/byte_progress.require` takes only an exact bool. [build.sh](build.sh) builds
that packet's probe. Relocation fields are masked in the comparison and checked
against the #115 location proof of the census helper; no field value is taken
from #115 into a body.

    bash research/work-items/RE-002-node115-deps-wave-annotation/build.sh BUILD1
    bash research/work-items/RE-002-node115-deps-wave-annotation/build.sh BUILD2
    python3 research/work-items/RE-002-node115-deps-wave-annotation/census.py --write BUILD1 BUILD2
    python3 research/work-items/RE-002-node115-deps-wave-annotation/census.py

## Registry

Three new windows `node115-deps-wave-annotation-*`, component foundation,
dependency vendored-crates: serde generic code instantiated for first-party
action types, not first-party credit. 21,588 B are new; none of the three
extents was registered before.

## Limits

- The probe's type definitions are the reconstruction of the earlier packet;
  this packet adds no type evidence of its own beyond the three matches.
- The scan found no other relocation-qualified body. For the SetPerpDex vote
  variants, VoteGlobalVaultModification and EvmRawTxAction on part list p15 the
  best same-length bodies are far off, see offline.log, so those need other work.
