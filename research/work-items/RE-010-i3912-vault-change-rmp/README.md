# RE-010 #3912 | The rmp-serde writers of VaultChange, 6 functions, 7,425 bytes

- Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. No captured code was run. No gate changes.

## Result

**6 functions, 7,425 bytes are equal outside relocation fields** (6,778 bytes raw-equal), two compiled bodies.
Each window is a complete .text FDE. None of the six extents was registered on origin/main before this packet.

| extent | bytes | writer | what it is |
| --- | ---: | --- | --- |
| 0x4d806b0..0x4d80bb8 | 1,288 | Serializer<Vec<u8>> with_struct_map | `<VaultChange as Serialize>::serialize` |
| 0x28bc5f0..0x28bcaf8 | 1,288 | same body | copy in another program |
| 0x44a8f20..0x44a9428 | 1,288 | same body | copy in another program |
| 0x4d80e70..0x4d81313 | 1,187 | to_vec_named (FallibleWriter, struct map) | `<VaultChange as Serialize>::serialize` |
| 0x28bbf10..0x28bc3b3 | 1,187 | same body | copy in another program |
| 0x44a87c0..0x44a8c63 | 1,187 | same body | copy in another program |

The type is `VaultChange` from src/node115-alt-trading-action-serialize/src/vote_global.rs, unchanged:
keys v n d c l a w p s, v an address written as 0x-hex, n and d `Option<DecimalString>`, c and l
`Option<u64>`, a and w `Option<bool>`, p `bool`, s `Option<Side>`. Part lists had these as shapes
def1bfa000 and 6e08bc4f8b, nearest labels "Serialize for VaultChange", "Serialize for Side" and a serde
visitor; the labels were nearest-neighbour guesses, the bodies are VaultChange.

[comparison.json](comparison.json) has the records, relocations and callees, [bodies.bin](bodies.bin) the
compiled bodies, [offline.log](offline.log) the commands and their output.

## What made them match

With the RE-010-alt-action-serializers harness the two writers are 1,276 and 1,175 bytes. The only
difference is the call for `p`: #115 calls the shared `serialize_field::<bool>` with the key pointer
and length as arguments (0x4e0d420, 152 bytes, six callers; 0x4e0f0d0, 285 bytes, nine callers),
the harness calls a copy into which LLVM folded the key `p`, because VaultChange was its only caller
in that codegen unit. `SerializeStruct::serialize_field` of rmp-serde 1.3.0 is `#[inline]`, so every unit
gets its own copy. In #115 the writers share a unit with other records that write `bool` fields
(the Vault writer 0x4d7e5d0 and 0x4d73bb0 / 0x4d74060 call the same helpers).

[harness/src/bin/vault_change.rs](harness/src/bin/vault_change.rs) adds a stand-in for those records:
a local trait `Company` implemented for VaultChange. rustc places an impl method by its self type, so
its instances land in the same unit as `VaultChange::serialize`. Three details were needed, each seen in
the build (offline.log has the sizes):

* The stand-in must write the `bool` fields after six other fields. The call for `p` in VaultChange is a
  cold call site (inline threshold 45 against cost 70, -C remark=inline). Call sites early in a writer
  have threshold 325 and are inlined: in the final build the six leading writes of the stand-in are
  inlined and its four late ones stay calls. With the bool writes early, VaultChange stays the only
  out-of-line caller and the key is folded again (seen in development builds, not logged).
* Its `bool` keys must have lengths other than 1, otherwise LLVM folds the length (0x4e0d420 takes it).
* Its `Option<bool>` keys must have length 1: the #115 helpers 0x4e0f1f0 (321) and 0x4e0d520 (309)
  take the key pointer but not its length.

The stand-in is a build device, not a claim about the node's types. Its own functions are not compared.

## Observed, inferred, unknown

* Observed: equal length and bytes outside relocation fields for all six FDEs, from two clean builds
  with the same result. String and data operands that the compiler emits as literals agree (39 checks),
  every direct call lands on an FDE start. Negative controls (one flipped byte, one-byte shift) fail.
* Observed, callees: the field writers called by the 0x4d8 pair have the #115 lengths (152, 285, 309,
  321, 264, 333). Callee extents that differ (50 of 132 call fields over the six windows) are rmp
  `write_str`, `write_uint`, `write_map_len` and Vec reserve copies, which other units of #115 inline
  differently. No credit is taken for callees.
* Observed: callers of 0x4d806b0 are serialize_newtype_variant 0x5303d30 and serialize_entry 0x5307770 /
  0x5308ca0 (registered by other packets). The RE-010-alt-action-serializers records for 0x227b7a0 and
  0x41aafc0 name their callee RegisterTokensAndQuestion::serialize, but in #115 those calls go to
  0x28bc5f0 and 0x44a8f20, the VaultChange writers. Not changed here.
* Inferred: the attribution to action-wire (VoteGlobalAction payload, keys and type from the existing
  model). The node's module for VaultChange is unknown; only its unit company is observed.
* Not checked: exception tables, final placement.

## Reproduce

Linux x86-64, rustc and cargo 1.95.0, Python 3.12, from the repository root. Dependencies are vendored.

```sh
p=research/work-items/RE-010-i3912-vault-change-rmp
python3 -B $p/rebuild.py --build $TMPDIR/vcp1 --write   # first clean build, stores and registers
python3 -B $p/rebuild.py --build $TMPDIR/vcp2           # second clean build must reproduce it
python3 -B $p/rebuild.py                               # replay from the committed files
python3 -B tools/run_tests.py --only tests/test_vault_change_rmp_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```
