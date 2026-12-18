# RE-001 #3914 · Maintenance and both tree cursors in one Rust link

Component l1-shared. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f92be44fba. The [16-unit caller](../RE-001-agent-drop-3be847a/)
at 253017babd matched 0x3be7fc0 but missed both cursors. The
[six-unit link](../RE-001-agent-cleanup-39052e0/) at 1f6dde246f
matched both cursors but shortened the caller by 32 bytes. Can the
full caller, including its exception paths, reach matching cursors and
the matching pending-tree destructor together?

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and GNU binutils 2.42.

```sh
D=research/work-items/RE-001-agent-cursors-39094e0
(cd "$D" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$D/build.sh")
python3 -B "$D/check.py" "$tmp" >"$tmp/cursors.log"
cmp "$D/offline.log" "$tmp/cursors.log"
objdump -d -Mintel --start-address=0x39094e0 --stop-address=0x390988a artifacts/node/115/hl-node
objdump -dr -Mintel --start-address=0x3c710 --stop-address=0x3caba "$tmp/first/release/pending_prune"
```

[build.sh](build.sh) preserves the earlier links as controls. It moves
the independent Rust maintain function into a module and changes the
binary codegen unit count to five. Both builds use the same locked,
offline [dependency set](../RE-001-agent-tree-inserts/allocator.lock),
two library units, release optimization 3, overflow checks, ThinLTO and
emitted relocations. Neither ELF runs. Pass --write to check.py to
regenerate [comparison.json](comparison.json), which retains linked
bytes, field destinations, raw differences, symbol and frame records.

## Evidence

ELF virtual addresses and half-open extents. Offsets below identify
the start of each four-byte displacement. The call at 0x2be4149 uses
0x64e7908 to reach [0x3be7fc0,0x3be8654). In the five-unit builds,
[0x3a880,0x3af14) has all 31 fields at the original positions, equal
frame instructions, identical 96-byte exception data and all 15 decoded
routes. Both direct and cleanup paths converge on the same two cursors.

| Target FDE | Linked VA | Caller displacement offsets | Raw equal |
|---|---|---|---|
| 0x39052e0..0x390568a | 0x3cac0 | +0x1e3, +0x497, +0x657 | 906/938 |
| 0x39094e0..0x390988a | 0x3c710 | +0x537, +0x5b7 | 906/938 |
| 0x3933940..0x39339cb | 0x3d110 | +0x5f2 | 136/139 |
| 0x3935f50..0x3935fdb | 0x3d500 | +0x607, +0x61c, +0x66f, +0x67c | 136/139 |

Both drop wrappers call their respective cursor at +0x77. The cursor
fields at decimal offsets 229, 298, 499 and 904 use sdallocx via
0x64df4a0. Both unwrap paths use 0x64df830 and the navigate.rs
locations at 600/48 and 198/39. The caller's +0x330 reaches
0x3ec7f10, whose +991 and +1012 decimal fields both reach
[0x392ffe0,0x3930331), linked at 0x3d1a0. Its 825 non-field bytes
all agree. The insertion and destructor each have four extra trailing
DW_CFA_nop bytes in the build. The CIE and remaining frame instructions
and exception tables agree after resolving pointers.

## Implementation and comparison

[Offline results](offline.log) cover ten distinct FDEs in each link.
6,527/6,851 positions agree raw. All 6,519 outside 37 GOTPCREL, 27
PLT32 and 19 PC32 fields agree. The checker requires a corresponding
decoded reference and linked relocation at every site. It resolves the
section-relative writer call at 0x4717440+117 to the raw-equal 471-byte
0x45927a0 counterpart. The other nine bodies qualify after field checks.
Each build rejects 6,851 one-bit source mutations, 83 redirected target
operands and 40 shortened or extended extents. Repeated calls count once.

The original 16-unit controls reproduce 138 and 142 raw positions in
the two cursors. The first three fields instead occur at 394, 454 and
856. Their pending destructor has 14 non-field differences in the
ranges +67..74 and +500..507 inclusive. The module and unit choices
are a code generation experiment. Original source layout is unknown.

## Remaining gaps

This result cannot be combined with the earlier 39-helper count.
Following +0x1d6 now gives 631 bytes versus 389 at 0x3900d60. The
primary retain wrapper at 0x3ed36d0 reaches a 677-byte loop versus
1,265 at 0x3d97a90. The five linked retain sizes are recorded, including
an 895-byte loop outside this caller comparison. Next isolate the
inlining change in the primary retain and the tree insertion. Recursive
allocator and panic implementations, data and vtable placement, the
full denominator and ELF identity remain open. No new window or gate.
