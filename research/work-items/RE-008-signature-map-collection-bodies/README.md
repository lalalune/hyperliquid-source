# RE-008 #3928 · Partial: collection bodies of the validator signature maps

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which map types are behind the uncompared BTreeMap bulk append 0x4cccd80 / 0x4d12930 and the
`vec::IntoIter` drop 0x59d42b0 / 0x59d5780?

## Result

**2 functions, 852 bytes are equal to #115 outside relocation fields** (792 bytes are equal with them). They are in
[census.json](census.json); the compiled body is in [bodies.bin](bodies.bin).

The bulk append also matches at both addresses (3,539 bytes each), but
[RE-002-node115-btree-bulk-far-copies](../RE-002-node115-btree-bulk-far-copies/) registered those windows at the same time and
keeps them. This packet first landed with four windows and was cut to two; the row type below is its only addition there.

| extent | bytes | body |
| --- | ---: | --- |
| 0x4cccd80, 0x4d12930 (not counted) | 3,539 each | `BTreeMap` bulk append, rows `(Hash32, ValueState<Validator, CValidator, Signature>)` |
| 0x59d42b0, 0x59d5780 | 426 each | drop of `vec::IntoIter<(u64, UniqueKeyState<AbciDigest, CValidator, Validator, Signature>)>` |

The two addresses of a row are separate copies of the same instructions in the target. One compiled function is
compared with both, so the packet has one distinct body, not two.

## Build

[build.sh](build.sh) takes the [vendored-p05 JSON harness](../RE-001-node115-vendored-p05-json-access/README.md), applies
the [newtype-reader patch](../RE-008-staking-json-newtype-readers/fields.patch) (12 codegen units) and adds
[roots.rs](roots.rs):

* `UniqueKeyState<Hash32, Validator, CValidator, Signature>`, alone and as an `L1Map` value. This key and signer
  order was not instantiated by the harness; it is what emits the bulk append.
* four field variants of the auction record `GasAuctionChange`. They are left over from a search for another reader
  (0x46c6460, not solved), contain no signature map and are **not** claimed to exist in the node. Without them the same
  source of the `IntoIter` drop compiles to 410 bytes, with them to the target's 426. The likely reason is a different
  placement in codegen units (the drop moves to another object); that was not traced further.

## Controls

* Roots: with only the first item, 0x4cccd80 and 0x4d12930 match and the `IntoIter` drop does not. Nine other small
  root sets (one or two of the variants, or more maps over the digest-keyed state) did not reproduce the drop either.
  The set used here was therefore **selected because it matches**; the drop's equality shows what the function is, not
  that the node's crate has this content.
* Codegen units: the first item plus a digest-keyed map, built with 14 units in either reader band, reproduces neither pair.
* Overlap: `census.py` refuses extents another packet registers. Seven more equal bodies are listed in `plan.json` under
  `left_to_others`: other packets or workers have them, so they are neither saved nor counted.
* Corruption: `census.py --verify` flips one unmasked byte of every body and requires the comparison to fail.
* Boundary: every extent is a complete `.eh_frame` range and the equal-length `STT_FUNC` of the compiled object.
* Two separate builds in different directories reproduce both ([offline.log](offline.log)).

## Observed, inferred, unknown

* Observed: equal length, equal bytes outside relocation fields, and the operand checks of the shared JSON census.
* Inferred: the type arguments. A bulk append or a drop fixes the size, the alignment, the key comparison and the owned
  allocations of a row, not the names: any types of the same layout, order and drop would give the same body. The names are
  those of the harness.
* Attribution: `foundation`, dependency `rust-alloc`. These are standard-library bodies; no staking function is credited.
* Not checked: LSDA contents. Relocation fields are masked; their values were not produced by a link.

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-008-signature-map-collection-bodies
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked
python3 -B $p/census.py --verify --rebuild $d/t/release/deps
python3 tools/run_tests.py --only tests/test_node115_signature_map_collection_bodies.py
```

Static analysis only; the captured node was never executed.
