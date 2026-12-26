# RE-010 #3912 · HIP-3 buffered sub-deployer writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reconstruction at b2dd7370ab9. No node or probe execution.

The [round 3 owner decisions](../RE-001-node115-ownership-rules/answers-round-3.tsv)
assign two writers of `SetSubDeployerInput` to action-wire. HIP-3 and outcome
deployment both use this name. Which payload does each function consume,
and can both compiled bodies be reproduced?

## Result

| Target FDE, exclusive end | Incoming call | Object bytes | Raw equal | Outside relocation fields |
| --- | --- | ---: | ---: | ---: |
| 0x459ec70..0x459f3a1 | 0x467d674 | 1,841 | 1,668 | 1,661/1,661 |
| 0x45a09f0..0x45a11c3 | 0x467bc2e | 1,955 | — | unmatched, target has 2,003 bytes |

One of two functions agrees outside the object's relocations. Neither is
raw-equal. The [registry shard](../../byte-windows/re-010-i3912-hip3-sub-deployer-content-115.json)
tags serde's `ContentSerializer::serialize_newtype_struct` as a vendored
dependency, like the nested writer at 0x459eb40. The second candidate is
kept in full without a mask or aligned comparison. No gate change.

## What distinguishes HIP-3

Both targets read a vector pointer and length at offsets 8 and 16 from
the fourth argument. They advance by 22 bytes per record. The variant
pointer starts one byte into each record. At +365 and +363 respectively
they call 0x44a48f0, already matched to `Hip3SubDeployerActionVariant`
by [the serializer packet](../RE-010-alt-action-serializers/comparison.json).
The address starts one byte beyond that pointer. Both writers call
0x459eb40 with the name `Address` and construct `User`. They fetch
`allowed` one byte before the variant. This layout and the nested call
distinguish them from the outcome records.

[driver.rs](driver.rs) uses the existing HIP-3 variant and User types,
an explicit field layout and an inlined Serialize implementation. It
instantiates the buffered collection inside a tagged action. The outer
enum is a harness, with no claim on the enclosing action's full schema.
A probe using the ordinary derived model produced 781- and 876-byte
newtype writers with separate sequence helpers. An inlined model gave
the bodies above. Removing the JSON user left the 1,955-byte candidate.
Removing the MessagePack user left the 1,841-byte match. That identifies
the two probe instantiations. The unmatched node instance remains inferred.

For the match, [record.json](record.json) stores all 45 four-byte fields.
Replay independently decodes the instructions, verifies the six strings,
and resolves all 39 code references, including 24 through relocated GOT
slots. The destination list records the field offset, operand destination
and resolved address. Recording an address alone does not establish the
identity of its callee. The compiled CIE, 84-byte FDE and 145-byte LSDA
agree with #115 after the link fields are computed. [offline.log](offline.log)
records the two body hashes and nine corruption controls.

## Reproduce

Use rustc 1.95.0 on x86-64 Linux with the locked vendored dependencies.
The build stops at the relocatable objects. Starting at the repository root
with a new output directory, run

```sh
p=research/work-items/RE-010-i3912-hip3-sub-deployer-content-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --controls
mkdir -p work
bash "$p/build.sh" work/sub-deployer
python3 -B "$p/verify.py" --build work/sub-deployer --controls
python3 -B -m unittest tests.test_i3912_hip3_sub_deployer_content_115
```

Next compare the first insertion into the struct's field vector in
the MessagePack instance. The 1,955-byte build writes the first field
directly to the allocation. The node tests capacity and retains the
growth path at +495.
