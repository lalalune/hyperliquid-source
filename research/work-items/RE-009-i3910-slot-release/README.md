# RE-009 #3910 · Slot scan error and iterator cleanup

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `6a81aef057`. Static comparison only. Can one Rust row type
explain both the iterator consumed by batch deletion and the destructor
also called from the prefix scan?

## Evidence

Original ELF virtual addresses, exclusive ends. Each range is a full decoded
FDE and a complete STT_FUNC in the new object. Results from two fresh builds
agree on the selected sections, relocations and exception records.

| Range | Inferred role | Raw bytes equal | Outside RELA | Placed |
| --- | --- | ---: | ---: | ---: |
| 0x3d56240..0x3d56360 | alloc IntoIter drop | 266/288 | 264/264 | 288/288 |
| 0x3d57b50..0x3d57b80 | error drop glue | 44/48 | 44/44 | 48/48 |

The [LtHash caller](../RE-009-i3923-abci-lthash-erase/README.md)
calls 0x3d4c440 at 0x3c27ee9. In that
[batch delete](../RE-009-node115-whole-storage-proof/README.md),
0x3d4c5f3 and 0x3d4c67d both call 0x3d56240. On the normal path the
iterator skips the value cleanup for row tag zero at +56. For other
rows it reads the inner tag at +64. Tags below two skip destruction,
two dispatches through the first table slot, and the remaining buffer
arms free only for nonzero capacity. The empty interval skips the
element loop. The allocation release scales capacity by 96.

After a cleanup throws, the loop at 0x3d56340 advances by 96 and tests
the outer tag at 0x3d56349 before calling 0x3d57b50 at 0x3d56353.
The [scan](../RE-001-i11358-w13n5-storage-prefix-scan/README.md)
independently binds this shared helper at 0x3d4a5b6 after testing
[rsp+0x78] and passing rsp+0x80. These are selected xrefs.

## Implementation and comparison

[probe.rs](probe.rs) uses opaque 56-byte keys and 32-byte successful
values. [rowerror.rs](rowerror.rs) adapts the error model from the
LtHash caller. The owned wrapper delegates destruction once to a
separate module. ThinLTO inlines that cleanup in the hot loop and keeps
the shared call during unwinding. Direct local ManuallyDrop destruction
produces 256 bytes instead of 288. The allocator prefix comes from
[the root drop probe](../RE-009-node115-abci-root-node-drop/probe.rs).
No Cargo graph or native link is needed.

[census.json](census.json) retains both unplaced bodies, the 256-byte
control, every four-byte field and both sets of frames.
[bodies.bin](bodies.bin) contains only placed compiler output.
The verifier uses the scan xref for the error destination, the
LtHash packet's sdallocx and panic slots (0x64df4a0 and 0x64df4c0,
RELATIVE to 0x635de30 and 0x1680cab), and the ELF import for
_Unwind_Resume. All seven fields use destination minus field VA minus
four. No other code bytes change.

FDE initial PC and CIE distance are resolved separately. The compiler
frames are four bytes longer due to trailing DW_CFA_nop padding.
The iterator CIE personality pointer resolves via 0x64efa28 to
0x5cad7b0. Its LSDA at 0x30578c matches all 28 bytes. The error CIE
matches directly and has no LSDA. The checks reject truncation, shifted
entries, one bit flipped in each placed byte, each destination shifted
by one and a shifted LSDA.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
LLVM 22.1.2, GNU ar 2.42, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
Both builds use four codegen units, opt-level 3, overflow checks and thin LTO.
No captured program or compiled probe runs.

```sh
p=research/work-items/RE-009-i3910-slot-release
for i in a b; do
    bash "$p/build.sh" work/rows15$i
    python3 -B "$p/census.py" work/rows15$i >work/slots15$i.log
    cmp work/slots15$i.log "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial generation used `python3 -B "$p/census.py" work/rows15a --write`,
then `python3 -B "$p/census.py" work/rows15a --register` and `make catalogue`.
[offline.log](offline.log) records the checks.

## Limitations

Count each range once as a dependency allocated to storage. The original
types, actual dynamic destructor table, reachable error variants, helper
internals, final linked unwind layout and component denominator remain
open. Neither caller is included. Next compare the exceptional iterator
cursor store relative to the key buffer cleanup in 0x3d4c440. No gate change.
