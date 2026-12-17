# RE-002 · Four UserState reader methods

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [MessagePack reader build](../RE-002-node115-elf-rmp-message-readers/)
emits three Serde visitor methods and one rmp-serde number reader that
correct the literal differences in four existing
[HSE3 windows](../RE-002-i3929-harness-same-extent-wave3/). Each old
candidate agreed on the ELF relocation layout. Their five remaining
literal differences use 32 or 60 where the target and the new objects
both use 36.

| #115 FDE | Compiler symbol | Model | Old raw equal | New raw equal | Outside relocations |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x283f770` | visit_bytes | 1311 | 102 / 122 | 103 / 122 | 102 / 102 |
| `0x284eb40` | visit_newtype_struct | 1895 | 92 / 112 | 93 / 112 | 92 / 92 |
| `0x285a340` | visit_str | 1222 | 102 / 122 | 103 / 122 | 102 / 102 |
| `0x348f240` | any_num | 251 | 662 / 713 | 664 / 713 | 649 / 649 |
| Total | | | 958 / 1,069 | 963 / 1,069 | 945 / 945 |

The [comparison](comparison.json) retains all four original differences.
Use the existing reader `bodies.bin` and original IDs. No linked bytes
enter the compiler image. All 31 four-byte fields remain unresolved.
None of the four functions is raw exact. The evidence concerns these
dependency methods and does not establish a unique type identity,
the complete graph or whole ELF equality.

## Matching the correct copy

The visitor methods each qualify at three different FDEs. Verify three
complete 5,554-byte `any_inner` witnesses and follow their direct calls
at operand offsets 3606, 3979, 4753 and 4799. The latter two byte-slice
branches at 3979 and 4799 call the same visitor within each copy.

| Caller | visit_newtype_struct | visit_bytes | visit_str |
| --- | --- | --- | --- |
| `0x1949fc0` | `0x284eb40` | `0x283f770` | `0x285a340` |
| `0x32e6100` | `0x43ec900` | `0x43e6d70` | `0x441dce0` |
| `0x4973dc0` | `0x4d48c90` | `0x4d46900` | `0x4d51140` |

Only the first row corresponds to the three HSE3 IDs. All callers
reach the single `any_num` through GOT slot `0x64e2e28` at offset 168.
Verify the R_X86_64_RELATIVE entry for this slot. The caller object has
three PC32 addends into one shared jump table. Preserve 896, 968 and
1868 from the actual object in the comparison even though the existing
reader model represents each table separately. All callers and other
copies are uncredited witnesses.

## Replay

The [offline log](offline.log) includes two independent Rust builds,
the original full reader replay, and the bounded comparisons. Use
Rust 1.95.0, Python with pyelftools, and installed vendored sources.
Each build writes a separate empty root. No node execution is required.

```sh
set -e
p=research/work-items/RE-002-node115-rmp-user-state-visitors
r=research/work-items/RE-002-node115-elf-rmp-message-readers
(cd "$p" && sha256sum -c MANIFEST.sha256)
a=$(mktemp -d)
b=$(mktemp -d)
for root in "$a" "$b"
do
  CARGO_BUILD_JOBS=2 bash "$r/build.sh" "$root"
  python3 -B "$p/rebuild.py" --objects "$root/objects"
done
python3 -B "$r/replay.py" "$a" "$b"
```

The verifier scores all 142 same-length model comparisons and checks
the claimed model against the complete STT_FUNC section. Require rejection
for all 945 single-bit literal corruptions, 31 omitted fields and eight
shifted starts. The earlier negative comparisons remain visible.
