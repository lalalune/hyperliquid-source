# RE-002 #11389 · Which row and tree helpers does the Take suffix use?

Foundation, rust-core and rust-alloc. Linux x86-64 #115 ELF VAs.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6e24020470e3d7fbebf249ea5b56c66c0419e607.

## Reproduce

From root with make fde-index, Python 3.12, Capstone 5.0.7, binutils
2.42 and rustc 1.95.0. The script compiles temporary objects twice.
See offline.log for flags, hashes, raw hex and instruction references.
No captured execution or linking.

    d=research/work-items/RE-002-node115-i11389-a/take-88-slice
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Append owners.rs to ../take-88-guards/take.rs to retain multiple
owners and a map iterator as suggested by the rsc6_nodeops_rv1 probe.
Select the slice by the collector's actual first relocation including
the LLVM suffix. Follow that slice's two direct object edges.
The prior collector harness produced a 324-byte slice. This eight-unit
build reproduces the entire suffix destructor and both callees.

| Existing window | Raw | S+A-P |
| --- | --- | --- |
| node115-rsc-2ee8820 | 890/934 | 934/934 |
| node115-w2-thinlto-2ecf610 | 342/350 | 350/350 |
| node115-l1map-layout-2ee7f30 | 148/155 | 155/155 |

The normal tree path calls navigation at 0x2ee89fd. Cleanup calls
single-row drop at 0x2ee8bac, which loops over dying_next at
0x2ee7fb6. Helper addresses use those existing independent windows.
Both unwrap locations have duplicate records. Resolve the object's
absolute path relocations against the unique 95-byte navigate.rs
string and match the two 24-byte RELATIVE records by content and
independent iterator LEAs at 0x2f0ac1c and 0x2f0ac2b. Swapping them
fails at +861 and +876. All 15 omissions and 1439 single-byte
mutation trials fail per build. No masks.

## Controller handoff

Upgrade node115-rsc-2ee8820 to placed hex. Preserve the other two
windows and count no new length. No gate. This layout is representative.
The collector here is 320 vs 308, so joint collector identity remains
open. External slots and PLT placement do not prove implementations.
Next compare dying_next and both exception tables. Baseline make
verify failed on the unrelated perp_trade_limits.rs packet digest.
