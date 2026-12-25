# RE-008 #3928 · Deploy-action names read from buffered content, and seven map constructors

Target: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: [the dex registry packet](../RE-007-node115-dex-registry-identity-batch-10/) rebuilt the action-name visitor for MessagePack, but the
twins at 0x2ba4330 and 0x444e060 were 103 bytes longer. What do they accept that the harness did not? Static comparison of compiler
output only. Nothing captured or compiled was run.

## Result

**9 functions, 8,744 bytes are equal to #115 outside relocation fields** (8,350 bytes raw-equal).

| start | bytes | harness function |
| --- | ---: | --- |
| 0x2ba4330, 0x444e060 | 2,802 each | `Hip3DeployAction` name visitor, `visit_bytes`, serde_json error |
| 0x23a0af0 | 484 | `BTreeMap::from_iter`, 20-byte address key, 224-byte value |
| 0x23a13b0 | 477 | same, 8-byte key, 88-byte value |
| 0x23ab0b0, 0x23b39d0 | 475 each | same, 32-byte key, 72- and 88-byte value |
| 0x51692b0 | 423 | same, 8-byte key, 104-byte value |
| 0x23b5f60, 0x515f4c0 | 403 each | same, 16-byte key with a tag, 8-byte value |

[patch.py](patch.py) edits a copy of that harness:

* `setFeeScale` becomes a second name of `SetDeployerFees`. Both names store index 9 in the node, and `setFeeScale` is in its list
  of expected names, right after `setDeployerFees`. As a separate variant it would shift every later index.
* The visitor is reached through an untagged enum, that is through serde's buffered `Content`, with a serde_json error. The
  MessagePack error type gives a frame of 0x38 bytes and 2,816 bytes; the serde_json one gives the 0x18 and 2,802 of the node.
* Seven value records with the sizes above are added for the map constructors.

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside the recorded four-byte relocation fields. Every direct call lands on an unwind-table
  start; strings, constants and the kind of relocated data agree (counts in [census.json](census.json)); one flipped byte per body is
  rejected. A second build in another directory gave the same bodies.
* Inferred: the node reads deploy actions from buffered content somewhere. The harness enum only stands for such a caller; which record
  does it, and whether it is untagged or internally tagged, is not established.
* The map values are **not** identified records. Their size, the position and use count of the niche, and whether their drop
  contains a map are what the node code fixes; names and fields are free. The 224- and 88-byte ones extend the harness staking
  records by unnamed words, which does not show that the node uses those records there.
* Not checked: LSDA contents, vtable entries. Relocation values were not produced by a link. No gate changes.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools, GNU binutils, from the repository root.

```sh
p=research/work-items/RE-008-node115-deploy-action-content
d=$(mktemp -d); bash $p/build.sh $d/b
python3 -B $p/census.py --verify --rebuild $d/b/objects
python3 -B -m unittest tests/test_node115_deploy_action_content.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`census.py --write DIR` regenerates census.json and bodies.bin, `--register` the window shard, followed by `make catalogue`.
