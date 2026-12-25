# RE-008 #3928 · Signer scratch sort cleanup frame

Staking, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and Rust base 2ad4c34ea5eb3990afbdd576fbf28a3dc9d1c94e.
Static ELF VAs, ends exclusive. This extends signer-sort-unwind using
the same MIT bridge and probe and the licensed Rust 1.95.0 sysroot.

## Reproduce

From repository root with assertions enabled. Exact compiler commands
are in replay.sh and versions and source digests in offline.log. Linking
is disabled. Only compiler outputs and the pinned ELF are inspected.

    make fde-index
    q=research/work-items/RE-008-staking-signer-rows-3dbfff0/signer-scratch-frame
    bash "$q/replay.sh" >work/scratch.log
    cmp "$q/offline.log" work/scratch.log
    sed 's/units=4 /units=8 /;s/"$d\/$run" >/"$d\/$run" negative >/' "$q/replay.sh" >work/eight.sh
    sed -i "s|^p=.*|p=$q|" work/eight.sh
    bash work/eight.sh >work/eight.log
    sed -n '/^target a6e289/,/^rejected terminal frame/p' work/eight.log | cmp "$q/eight.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

## Observation and comparison

The signer quicksort call at 0x42cc3ea reaches 0x4381c00..0x43822c2.
The compiler's PLT32 reference selects the scratch specialization.
Eight bridge units give an 88-byte terminal FDE starting at section
offset 32. Four units put it at offset 156 in a 240-byte section.
The emitted record is now 84 bytes including two trailing zeros.
The difference is consistent with terminal alignment. No bytes stripped,
masked or inserted. Eight-unit input retained as a negative control.

| Record VA | Raw equal | Placed equal |
| --- | ---: | ---: |
| scratch 0x4381c00 | 1698 | 1730/1730 |
| shared CIE 0x103d604 | 28 | 32/32 |
| FDE 0x129c3d8 | 73 | 84/84 |
| LSDA 0x336068 | 20 | 20/20 |

Two builds agree. Text fields use S-4-P including slot VAs for GOT.
The FDE encodes its backward CIE distance and signed field-relative
text and LSDA offsets. The CIE personality slot 0x64efa28 has RELATIVE
addend 0x5cad7b0. Target-derived placement. The only protected call
0x438229c..0x43822a2 uses the ordering panic slot 0x64dfb58. Cleanup
0x43822a4 saves the exception, copies from r14 to [rsp+24] with count
from [rsp+96] via memcpy at 0x43822b4 and resumes at 0x43822bd.
The other two regions have no pad. Mutating the pad gives 0x43822a5.
Changed code, referents and record fields fail comparison.

## Limits

Only the 84-byte FDE and 20-byte LSDA are additional here. Four units
also yield different quicksort (1508 vs 1524, call offset 0x58a vs
0x59a), median (199 vs 220) and drift (1699 vs 1683) bodies. No
single-build closure, original layout, runtime panic or libc claim.
No registry addition or gate requested. Next check the recursive and
median frame programs against the eight-unit call instructions.
