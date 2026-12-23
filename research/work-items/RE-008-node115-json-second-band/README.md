# RE-008 #3928 · Second-band JSON readers: Staking, CValidatorStakes, EpochState and eight more

Target: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which open functions of the high-address JSON band (0x3f0…-0x412…) follow from the state types already recovered
in the [alt-state decoders](../RE-008-alt-state-type-decoders/) and the [vendored-p05 harness](../RE-001-node115-vendored-p05-json-access/)?
Static comparison of compiler output only. Nothing captured or compiled was run.

## Result

**11 functions, 24,623 bytes are equal to #115 outside relocation fields and registered here** (22,879 bytes raw-equal).
The same builds also gave 27 bodies (44,217 bytes) that other packets registered first; they are listed under `skip` in plan.json and not counted. Component totals and every
row are in [offline.log](offline.log), relocations and operand counts in [census.json](census.json), compiled bodies in
[bodies.bin](bodies.bin). The larger ones:

| start | bytes | harness record |
| --- | ---: | --- |
| 0x408c260 | 8,764 | `staking::Staking` |
| 0x40d3500 | 4,852 | `CValidatorStakes` |
| 0x40daed0 | 3,919 | `staking::EpochState` |
| 0x358c240 | 3,478 | B-tree `bulk_push` of the outcome deployer map |

## What made the staking readers match

* The low-address copies were solved earlier: `Staking` 0x1ea22a0 in [staking-epoch-json](../RE-008-staking-epoch-json/) and
  `EpochState` 0x1f31850 in [epoch-default](../RE-001-foundation-epoch-default/). They need import limit 70, import evolution
  factor 0.5 and the Unix-epoch default of `start_time`. [build.sh](build.sh) keeps all three.
* The high-address copies call the inner `std::io::Error` drop (0x3f38b20) where the low ones call the `ErrorCode` drop. The
  harness feature `io-drop-value` (a second never-inlined user of that drop) gives this form. With it alone `Staking` goes from
  8,691 to 8,764 bytes and `EpochState` from 3,366 to 3,919, as in the node.
* `CValidatorStakes` (fields `max_n_validators`, `validator_to_stake`, `hv`) was still 4,828 bytes against 4,852. The node expands
  `BTreeMap::drop` of both the stake map and the validator set inside this reader (`IntoIter::dying_next` calls at 0x40d41f6 and
  0x40d42b6). One extra by-value consumer of each container in the driver reproduces that. Controls: no extra consumer gives
  4,828 bytes and the map consumer alone 4,490.

These switches are build devices. Which node functions play these roles is not established.

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside the recorded four-byte relocation fields. Every direct call lands on an unwind-table
  start. Strings, constants, jump tables and the kind of relocated data agree (operand counts in census.json). One flipped byte per body is rejected.
* Two independent rebuilds in different directories gave the same bodies (run on 2026-12-22, before the 27 were dropped).
* Two more equal bodies are left out because another packet has them: 0x23b8640 (registered) and 0x3f28f40 (skipped in plan.json).
* Inferred: record names. The compiler shares one body between readers of equal layout, so a symbol names a harness record of that
  layout and does not prove the node's type name. The `Vec…`/`Option…` elements of [vecseq.rs](../RE-001-node115-vendored-p05-json-access/harness/l/src/vecseq.rs)
  are stand-ins.
* Components: the owner table where it names a component, otherwise foundation. Dependency follows the crate that defines the function.
* Not checked: that each callee is the matching reader of the named record, LSDA contents, vtable entries. Relocation values were
  not produced by a link. No gate changes.

## Near misses of the same builds (not registered)

0x40a9490, 0x40de060 and four 753-byte readers are solved in [json-spot-outcome](../RE-008-node115-json-spot-outcome/).

| start | bytes | remaining difference |
| --- | ---: | --- |
| 0x3fa23f0 | 1,961 | two displacements, -6 against -4 |
| 0x23ab0b0 | 475 | one niche constant |
| 0x420aa40 | 687 | cleanup passes the address of a slot, not its value |

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools, GNU binutils, from the repository root.

```sh
p=research/work-items/RE-008-node115-json-second-band
d=$(mktemp -d); bash $p/rebuild.sh $d/b
python3 -B $p/census.py --verify --rebuild $d/b/staking/objects,$d/b/full/objects,$d/b/p05/release/deps
python3 -B -m unittest tests/test_node115_json_second_band.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`census.py --write DIRS` regenerates census.json and bodies.bin, `--register` the window shard, followed by `make catalogue`.
