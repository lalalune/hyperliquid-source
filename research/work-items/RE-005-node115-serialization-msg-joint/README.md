# RE-005 #3929 serialization, Msg and both signed payloads in one build

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Lane reference 6655586952, upstream bdff2bb196. Static evidence only.

## Evidence

Do the signed payload symbols that the matching dispatch actually calls
also match their own target bodies? The [first Msg build](../RE-005-node115-serialization-msg/)
reproduced the caller but reached 987 and 826 byte callees. The two
standalone payload builds left their connection to the dispatcher open.

At ELF VA 0x27006cc the entry calls 0x2b6aea0. The seven PC32 jump
table entries at 0x604ba4 select, among others, the branches below.
The call fields at offsets 1074 and 1144 are PLT32 with addend -4.
The replay follows their exact object symbols into the same compilation
and checks the entire indexed FDEs, references, exception records and
eleven plus six static path cases. Extents are half-open ELF VAs.

| Reader | Call VA | Extent | Raw equal | Outside RELA fields |
| --- | --- | --- | ---: | ---: |
| Dispatch | 0x27006cc | 0x2b6aea0..0x2b6bae9 | 3074/3145 | 3065/3065 |
| Tag 5 | 0x2b6b2d1 | 0x2706b60..0x2706f91 | 1051/1073 | 1045/1045 |
| Tag 6 | 0x2b6b317 | 0x2706fa0..0x27073de | 1071/1086 | 1066/1066 |

## Implementation and comparison

[joint.rs](joint.rs) combines the three independent MIT probes. The two
signature conversions have separate implementations and the payload
readers retain addressable function pointers. These are code generation
choices. The original crate organization is unknown. All unlinked text
sections equal the complete recorded objects for [Msg](../RE-005-node115-serialization-msg/bodies.bin),
[heartbeat](../RE-005-node115-serialization-signed-heartbeat/bodies.bin)
and [pair](../RE-005-node115-serialization-signed-pair/bodies.bin).
[Joint records](records.json) preserve the actual new symbols, 32 disjoint
four-byte fields and data, 185 CFA bytes and the 20-byte dispatch LSDA.
Each reader has only one qualifying same-length indexed target FDE.

Without taking both payload addresses the dispatcher still matches, yet
the two readers shrink to 1070 and 1083 bytes. Swapping only the payload
symbol references in the positive build is rejected even with identical
unlinked code. Two builds reproduce all three readers.

## Reproduce

From the repository root on Linux x86-64 with Python 3, Capstone, pyelftools
and rustc 1.95.0. The [replay](rebuild.py) uses the Msg build routine and
the signed heartbeat i64 extension. One CGU per bitcode rlib, 16 CGUs
and ThinLTO for the consumer, opt-level 3, overflow checks and v0 names.
Objects only, no Cargo graph, linking or captured execution. See
[offline.log](offline.log) for the command output.

```sh
p=research/work-items/RE-005-node115-serialization-msg-joint
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_msg_joint_115
```

## Results and limitations

This closes the two object call edges without adding byte-window credit.
The four other outlined message readers and snapshot reader remain ABI
boundaries. The signed scalar still needs its separate upstream comparison.
Allocator and GOT bindings, data references and helper limitations are
detailed in the three standalone packets. No vtable dispatch here. No
claim of linked placement, whole-node behavior or identity. Next connect
the tag 2 block header at 0x2cdc130 with its exceptional cleanup paths.
