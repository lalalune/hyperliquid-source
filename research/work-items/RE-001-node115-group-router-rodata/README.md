# RE-001 #3929 · Action group selection at 0x60a1f0

Component action-dispatch. Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e513b96f88. Can one Rust input table predict all 92 entries
after the compiler link layout changed?

## Reproduce

From the root on Linux x86-64 with rustc and cargo 1.95.0, Python 3.12.3,
Capstone 5.0.7, pyelftools and GNU objdump 2.42. Offline static analysis.
Neither the node nor the independent executable runs.

```sh
p=research/work-items/RE-001-node115-group-router-rodata
for i in a b; do
    bash "$p/build.sh" "work/groups-$i"
    python3 -B "$p/groups.py" "work/groups-$i" >"work/groups-$i.log"
    cmp "$p/offline.log" "work/groups-$i.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

f67f0d4da0 later made the shared RE-004 b19 `meta.rs` depend on `crate::spot_meta`, so the group harness no longer
compiles against the current tree. Check out `research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src`
at its parent revision 64667fec4e before running build.sh, in the same checkout directory (symbol hashes depend on the path).
Replayed that way on 2026-12-22: the table, its report and every check pass and records.json is reproduced. One log line
differs: this link put the selector at 0x30a70 and its table at 0x1da08, both 0x20 lower than recorded, with the same
39,577,288 shift. The reason for the different local link layout was not determined.

Use `--discover --register` on the Python command to regenerate the
window with the repository switch registrar. [build.sh](build.sh) uses
the existing RE-010 manifest and lock with 16-unit ThinLTO and checked
overflow. It adds save-temps and supplies the local groups objects to
the comparator with the same filename suffix as dependency objects.

## Evidence

The .rodata interval 0x60a1f0..0x60a360 (VA equals file offset) precedes
the direct Action router table. Its consumer is the full FDE
0x2bdb920..0x2bdba96. LEA 0x2bdb934 has bytes 48 8d 0d b5 e8 a2 fd.
The prior [group router analysis](../RE-010-node115-dispatch-low-group-router/README.md)
records calls from 0x2d3d06e and 0x2d3d630. The 92 reconstructed entries
reach 19 distinct instruction starts. Of these, +65 receives 67 indices
and +83 receives seven. Index 52 goes to +37 for nested selection.
[offline.log](offline.log) preserves the complete ordered destination vector.

## Implementation and comparison

The old linked code is not byte-identical to the fresh link. Six bytes
differ at +23, +272, +273, +306, +328 and +329, all within the registered
table or call displacements. The prior table VA was 0x1da38 and both
new builds place it at 0x1da28. The code stays at 0x30a90. For every
word the target placement therefore adds 39,577,304 to the old signed
value or 39,577,288 to the new one. The script checks both relations
against an independently placed object and checks the prior arm walk.
These are controls only. Neither linked executable supplies the result.

For [linked.bin](linked.bin), the shared comparator derives the table
base from the target LEA and applies the 92 PC32 addends of the initially
zero input section to the consumer and cell VAs. Every destination must
decode as a local instruction under both Capstone and objdump.
[records.json](records.json) binds the input digest, extent and reference.

## Results and limitations

Two builds agree. 368/368 linked bytes equal without masks. Both ±4-byte
shifts and flips at offsets 0, 184 and 367 fail. No additional code
credit. Callee identity, including the reason for differing vault calls,
the surrounding layout, unwind closure and the identity gate remain open.
Next compare other group classifier tables under this same link.
