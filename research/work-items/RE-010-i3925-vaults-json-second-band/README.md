# RE-010 #3925 | The second-band Vault JSON reader at 0x3feb630

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Question: which build of the existing JSON harness gives the 13,315-byte Vault reader [0x3feb630, 0x3feea33), and what
else does that build reproduce that no packet covers?

## Result

**1 function, 13,315 bytes is equal outside relocation fields** (12,393 bytes raw-equal), from 1 compiled
bodies. The Vault reader has 247 relocation fields. [census.json](census.json) holds the windows, fields and operand
counts, [bodies.bin](bodies.bin) the compiled bodies.

| start | bytes | credited to | compiled symbol in the harness (paths shortened) |
| --- | ---: | --- | --- |
| 0x3feb630 | 13,315 | vaults | `<&mut Deserializer<StrRead> as Deserializer>::deserialize_struct::<<trackers::Vault as Deserialize>::deserialize::__Visitor>` |

## What made it match

* The first Vault reader, 0x1ec1710 (11,587 bytes, [packet](../RE-001-node115-l1-vault-json/README.md)), calls its error
  and map drops out of line. 0x3feb630 has them inlined, like the other readers of the
  [second band](../RE-001-node115-foundation-p07-json-second-band/README.md). That needs a second never-inlined user of
  `drop_in_place::<io::Error>`, feature `second` of the
  [vendored-p05 harness](../RE-001-node115-vendored-p05-json-access/README.md).
* That harness still gives `lockup_duration` a serde default. The first-band JSON reader and both MessagePack readers have
  already shown that the field is required, so [build.sh](build.sh) removes the default in a scratch copy. It also uses serde_json 1.0.152,
  whose panic lines fit the node.
* Controls (offline.log): with the default the closest Vault body is 13,309 bytes with 1,416 of 2,384 instructions aligned;
  without feature `second` it is 13,272 bytes with 2,351 aligned. Neither is equal.

## Observed, inferred, unknown

* Observed: equal length and bytes outside the relocation fields, over whole unwind-table extents. The shared census also
  resolves every operand in the node: called functions are unwind-table starts, and strings, constants, jump tables and
  relocated data agree with the compiled object. 0x3feb630 is reached from 0x3f4ba40 and from the row reader 0x3f5c240,
  which also matches here, and refers to the description `struct Vault with 13 elements`.
* Two clean builds give the same bodies.
* The same build also reproduces 31 functions, 49,003 bytes, that other packets registered first. They stay in
  [scope.tsv](scope.tsv) but are neither saved nor counted here:
  * [RE-001-node115-foundation-p07-entry-vec-visitors](../RE-001-node115-foundation-p07-entry-vec-visitors/README.md): 0x38a1f30, 0x38a5f50
  * [RE-001-node115-foundation-p07-json-second-band-b](../RE-001-node115-foundation-p07-json-second-band-b/README.md): 0x3fe4f20, 0x3fe72a0, 0x4008df0, 0x402b240, 0x4032e70, 0x40da1f0, 0x41077e0, 0x411e5d0
  * [RE-001-node115-rust-core-p06-p05-drops](../RE-001-node115-rust-core-p06-p05-drops/README.md): 0x34a8150, 0x34a87a0, 0x34a88c0, 0x34ab690, 0x34abf00, 0x34ac080, 0x3f34230, 0x3f35810, 0x3f35940, 0x3f36150, 0x3f36c40, 0x3f375c0
  * [RE-002-node115-vendored-p16-json-second-band](../RE-002-node115-vendored-p16-json-second-band/README.md): 0x3f5c240, 0x3fc1750, 0x3fcca40, 0x3fcf3f0
  * [RE-008-node115-json-second-band](../RE-008-node115-json-second-band/README.md): 0x2682a70, 0x268ab90, 0x358c240
  * [RE-008-staking-json-newtype-readers](../RE-008-staking-json-newtype-readers/README.md): 0x3f28f40
  * [RE-010-node115-signature-tracker-json](../RE-010-node115-signature-tracker-json/README.md): 0x3655f00
* Inferred: the record names. They are harness names. Bodies of types with equal layout are shared by the compiler, so for the
  drops, map helpers and vector readers a name shows the layout, not the node's type. Several addresses share one body.
* First-party credit goes only to Vault (vaults), whose own field names are in the operands. The rest is credited to the crate that owns the generic code, as in the second-band packet.
* Not checked: exception tables, final placement and call destinations by identity. No gate changes.

## Reproduce

```sh
p=research/work-items/RE-010-i3925-vaults-json-second-band
bash $p/build.sh work/json2-a
python3 -B $p/census.py --verify --rebuild work/json2-a/target/release/deps
LOCKUP_DEFAULT=1 bash $p/build.sh work/json2-default
FEATURES= bash $p/build.sh work/json2-one-user
python3 -B tools/run_tests.py --only tests/test_vaults_i3925_json_second_band_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

Linux x86-64, rustc 1.95.0, locked offline dependencies vendored in this repository. [scope.tsv](scope.tsv) lists the
compared starts with their owner leads. No captured code was run.
