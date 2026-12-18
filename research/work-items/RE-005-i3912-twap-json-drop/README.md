# RE-005 #3912 · TWAP JSON error cleanup

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, ends exclusive. Base c50f97b5a3 plus the
[custom error comparison](../RE-005-i3912-twap-custom/README.md).
Static parsing and offline builds only. Both main extents already
appear in exact-copies.json at d1027405f6 as node115-xcopy-2df6730
and node115-xcopy-2dfd080. This independent build checks the caller
chain, table entries and cleanup split with zero new windows.

## Evidence

Why is the JSON error drop 488 bytes when the custom constructor
build emits 842? The matched JSON constructor at 0x2e325b0 references
0x2df6730 twice, at relocation offsets 121 and 210. In that target
FDE, 0x2df67cd compares the tag to 352. Equality branches to
0x2df68d7 and adds 16 to the argument. The tail jump at 0x2df68e2
passes that pointer to 0x2dfd080. This path keeps the nested drop
out of line.

[drops.rs](drops.rs) requests separate drop functions for the
[existing model](../RE-005-node115-error-drop-glue/README.md), its
Inner type and std::io::Error. In this build the compiler emits the
separate tag-352 cleanup. The previous 842-byte result is reproduced
as a control with the same model. The type names are inferences from
the model. The payloads of variants with no cleanup remain unknown.

| Target FDE | Model | Raw bytes | Fixed bytes | CFI rows |
| --- | --- | ---: | ---: | ---: |
| 0x2df6730..0x2df6918 | Error | 448/488 | 440/440 | 28 |
| 0x2dfd080..0x2dfd204 | Inner | 360/388 | 356/356 | 24 |

Two whole STT_FUNC symbols, two full FDEs, zero raw matches, two
relocation-qualified matches. [comparison.json](comparison.json)
records all differing offsets and both hashes. Only four-byte PC32,
PLT32 and GOTPCREL fields are masked. The addend is -4 except for
the outer table references at +84 and +368 with addends 620 and 724.

The three outer tables at 0x615708, 0x615978 and 0x6159e0 contain
156, 26 and 7 signed relative entries. The inner table at 0x615d94
has 36. The replay checks all 225 entries after splitting the shared
object section at those boundaries. Calls and tail jumps from the
outer function at operands +310, +393 and +444 reach the 209-byte
std::io::Error cleanup at 0x2df7230. Inner operands +76 and +329
reach the 226-byte T drop at 0x2dffc10. Both already have registry
entries. Their 189 and 210 fixed bytes match, with zero new credit.
All four bodies use 0x64df4a0 resolved to 0x635de30 for deallocation
and 0x63f0a50 for unwind resume.

## Reproduce

From the repository root with rustc 1.95.0, Python 3.12.3 and GNU
readelf 2.42. The locked drop model dependencies must be cached.
[build.sh](build.sh) reuses the custom error build and then compiles
a separate staticlib at opt-level 3 with overflow checks, 16 codegen
units and ThinLTO. Neither the probe nor the capture is run.

```sh
p=research/work-items/RE-005-i3912-twap-json-drop
for n in a b; do
  bash "$p/build.sh" "work/dropbuild10$n"
  python3 "$p/check.py" --objects "work/dropbuild10$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

[Both fresh builds](offline.log) agree. The replay rejects mutations
at the first and last fixed bytes of all four bodies and both ends
of every jump table. Replaying the parent chain includes six other
functions in the diagnostic totals only. This result does not settle
the original crate partition, allocator implementation, vtables,
LSDA or final linked layout. No gate change. Next explain the
five remaining MessagePack drop differences at 0x3025070 without
duplicating its existing window.
