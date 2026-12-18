# RE-001 #3914 · One maintenance caller with both cursors and all four retain passes

Component l1-shared. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 80ec0ff75d, using [the five-unit probe](../RE-001-agent-cursors-39094e0/)
merged via 95c3837175. Can one linked ELF reproduce the entire 1,684-byte
caller at 0x3be7fc0 with its four retain passes, both cursors and the
pending insertion? The pairs build does so outside checked relocation
fields. Of 63 distinct function targets visited, 54 match and nine
leaves have separate dependency placement evidence. The profile
rebuild also matches those nine leaves outside checked fields and
links a fifth retain pass from the separate expiry path.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12, pyelftools 0.33, Capstone 5.0.7 and GNU binutils 2.42.

```sh
D=research/work-items/RE-001-agent-edges-3900d60
(cd "$D" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$D/build.sh")
python3 -B "$D/edges.py" "$tmp" >"$tmp/edges.log"
cmp "$D/offline.log" "$tmp/edges.log"
python3 -B "$D/leaves.py" "$tmp" >"$tmp/leaves.log"
cmp "$D/leaves.log" "$tmp/leaves.log"
objdump -d -Mintel --start-address=0x3be8660 --stop-address=0x3be86ac artifacts/node/115/hl-node
objdump -dr -Mintel --start-address=0x44db0 --stop-address=0x44e16 "$tmp/first/profile"
objdump -d -Mintel --start-address=0x3d96e50 --stop-address=0x3d97260 artifacts/node/115/hl-node
objdump -dr -Mintel --start-address=0x8f5d0 --stop-address=0x8f675 "$tmp/first/profile"
objdump -d -Mintel --start-address=0x167ed30 --stop-address=0x167edcc artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3be81e5 --stop-address=0x3be8215 artifacts/node/115/hl-node
objdump -dr -Mintel --start-address=0x38655 --stop-address=0x38685 "$tmp/first/append"
objdump -dr -Mintel --start-address=0x3b3d0 --stop-address=0x3b929 "$tmp/first/append"
objdump -dr -Mintel --start-address=0x3b7a0 --stop-address=0x3bb78 "$tmp/first/drain"
objdump -d -Mintel --start-address=0x3d97890 --stop-address=0x3d97a86 artifacts/node/115/hl-node
objdump -dr -Mintel --start-address=0x3b5b0 --stop-address=0x3b793 "$tmp/first/drain"
objdump -dr -Mintel --start-address=0x3c560 --stop-address=0x3c756 "$tmp/first/pairs"
objdump -dr -Mintel --start-address=0x3a1e0 --stop-address=0x3a874 "$tmp/first/pairs"
```

[build.sh](build.sh) uses the prior independent Rust harness and its
[locked dependencies](../RE-001-agent-tree-inserts/allocator.lock).
Two clean offline builds use opt-level 3, ThinLTO, overflow checks,
two library and five binary codegen units and --emit-relocs. Each
retains six links. The control replays the previous .text hash and
both mismatched bodies. The append variant retains a separate function
merging two address sets. The drain variant also extends a set from a
drained vector in a separate function. Its third argument is unused.
Only the harness takes these function addresses. Neither is called from
maintain. Trim then moves the same unit-returning deque helper into
the library without an inline attribute. Pairs adds an iterator filter
that accepts every pair. The filter changes no selection policy.
Profile enables stats and profiling in tikv-jemallocator for the same
pairs source, using Ubuntu GCC 13.3.0-6ubuntu2~24.04.1.
These probes test code generation. The target's crate layout and
original iterator expression are unknown. No captured or rebuilt ELF runs.

## Evidence

All addresses are ELF VAs, ranges half-open. Offsets point to disp32
fields. The GOT call at 0x2be4149 through 0x64e7908 reaches
[0x3be7fc0,0x3be8654). Its +0x1d6 reaches [0x3900d60,0x3900ee5),
whose +0x166 reaches 0x370cdc0. That function's +0x56 leads to the
2,499-byte recursive insertion at 0x34bdda0. The caller's +0x59
reaches [0x3ed36d0,0x3ed39b9), whose +0x21 calls the primary loop
[0x3d97a90,0x3d97f81). The two lookups at +0x9c and +0x2fb reach
the same 0x4716520 as +0x74 in the link collector 0x3d973d0.

| Target | Control size | Append VA and raw equal | Drain VA and raw equal |
|---|---:|---|---|
| 0x3900d60 | 631 | 0x38fc0 · 381/389 | 0x3dd90 · 382/389 |
| 0x3d97a90 | 677 | 0x3a880 · 1237/1265 | 0x3af40 · 1235/1265 |

Both links also match 0x39052e0 and 0x39094e0 outside their eight
fields each. The 96-byte caller LSDA and all 15 routes agree with
the target. The caller itself matches at 1551/1684 and 1545/1684
positions raw respectively. Both miss offsets 554 through 571 and
574, outside all 31 fields. At 0x3be81ea the target loads and stores
the final four bytes of the key using esi, then copies 16 bytes using
xmm0. Both probes copy 16 bytes first and use eax for the tail.

The named loop at 0x3d97260 calls 0x3da7d60 at +0x37 and +0xcc.
In append this closure grows from 984 to 1,369 bytes. Its direct
call at +0x3d6 reaches insert_entry at 0x3a160. The target calls fold
at 0x3d3a760 via +0x358 and fold calls 0x370e9c0 via +0x85. The
append link still has a matching fold at 0x39ef0 reached independently
from merge at 0x3c4d0+0x37. It calls the same 0x3a160, consistent with
fold inlining in the closure. The two growth calls move from +0xd3
and +0x1bc to +0xe4 and +0x1cc and resolve to the matching 0x43bc600
counterpart. Drain restores the 984-byte closure including the fold
call and matches all 936 bytes outside 12 fields. Its nonce loop
0x3d97890 shrinks from 502 to 483 bytes. Append matches that loop.

### Restoring both loops and the key copy

The caller at +0x4b6 reaches [0x3ed33f0,0x3ed36c9), which calls
[0x3d97890,0x3d97a86) via +0x16. In drain at 0x3b5d2, rcx receives
the floor from [r13] before the first row's length test. In #115
the initial loop loads rdx from [r13] at 0x3d978ce only after the
zero-length branch. The compaction loop does the same at 0x3d979d5.
Trim restores both loads and matches 494/494 non-field bytes at
0x3e6c0 while retaining the 984-byte closure at 0x3e8c0. Its caller
at 0x39b20 still differs at the same 19 positions as drain.

Pairs at 0x3a40a now copies the key tail first using esi, then the
prefix using xmm0. The hash call at 0x3a430 corresponds to 0x3be8210.
Both caller bodies have 1,560/1,560 bytes equal outside 31 fields,
identical 96-byte exception tables and all 15 decoded routes agree.
The following addresses belong to this same pairs ELF.

| Target VA | Probe VA | Raw equal | Equal outside fields |
|---|---|---:|---:|
| 0x3be7fc0 | 0x3a1e0 | 1564/1684 | 1560/1560 |
| 0x3900d60 | 0x3ad70 | 381/389 | 381/381 |
| 0x39052e0 | 0x3b2b0 | 906/938 | 906/906 |
| 0x39094e0 | 0x3af00 | 906/938 | 906/906 |
| 0x3d97a90 | 0x3cdf0 | 1235/1265 | 1233/1233 |
| 0x3d97260 | 0x3d2f0 | 341/366 | 338/338 |
| 0x3d973d0 | 0x3cb70 | 617/631 | 615/615 |
| 0x3d97890 | 0x3c560 | 494/502 | 494/494 |
| 0x3da7d60 | 0x3d460 | 939/984 | 936/936 |

## Implementation and comparison

[edges.py](edges.py) follows references from maintain. [edges.json](edges.json)
stores linked bytes, target hashes, FDEs, relocation records, constants,
raw differences and omissions. Regenerate with --write. The generated
[log](offline.log) gives individual results. The denominator is 54
distinct targets per variant in the table below. The nine other endpoints are excluded from this table.

| Per build | Append | Drain | Trim | Pairs |
|---|---:|---:|---:|---:|
| Raw equal / field-qualified only / unmatched | 1 / 51 / 2 | 1 / 51 / 2 | 1 / 52 / 1 | 1 / 53 / 0 |
| Raw positions on matches | 25495/27379 | 25947/27861 | 26436/28363 | 28000/30047 |
| Equal positions outside fields | 25455/25455 | 25897/25897 | 26391/26391 | 27951/27951 |
| PLT32 / GOTPCREL / PC32 | 45 / 256 / 180 | 48 / 263 / 180 | 48 / 265 / 180 | 67 / 274 / 183 |
| Rejected mutations on matches | 28068 | 28560 | 29068 | 30787 |

The only raw match is 0x45927a0. Two copies of 0x43bd550 are checked
and counted once per link. Totals exclude misses. No pooling
between variants or with earlier packets. The verifier checks every
four-byte field against decoded operands and the complete .rela.text
inventory in each aligned extent, including calls resolved through
.text plus addends. It resolves imports, GOT slots, 79 distinct data
addresses including caller constants, panic locations and formatting
templates. Dependency source paths compare by crate and suffix after
/src/ with line and column. Rust sysroot paths compare in full.
It checks frame programs and exception tables after resolving pointers,
allowing four trailing DW_CFA_nop bytes as reported. Controls flip
one bit per linked position, redirect each target operand and perturb
each extent by plus and minus one byte.

## Dependency endpoints

In pairs, 56 GOT fields from distinct counted bodies reach nine
functions outside the comparison table. The verifier joins the
resolved addresses to complete FDEs and checks all 20,871 target bytes
against previously placed dependency bodies. The separate_placement
records list the incoming sites, original source slices and hashes.
The probe column gives unmasked results from the actual pairs link.
For unequal lengths it gives the rebuilt size only.

| Target VA | Placed equal bytes | Probe raw equal or size |
|---|---:|---:|
| 0x1680e40 | 30 | 22/30 |
| 0x1689420 | 266 | 258/266 |
| 0x5c826c0 | 29 | 26/29 |
| 0x5c827a0 | 19 | 16/19 |
| 0x6355830 | 194 | 178 bytes |
| 0x63577f0 | 12182 | 4847 bytes |
| 0x635a790 | 11 | 9/11 |
| 0x635a7a0 | 7975 | 3868 bytes |
| 0x635de30 | 165 | 152 bytes |

For example, the nonce loop's +0xd1 and +0xe5 both resolve through
0x64df4a0 to 0x635de30 and through 0xc70c8 to 0x7ddf0 in pairs.
The corresponding [jemalloc placement](../RE-002-node115-jemalloc-source-link/)
begins at offset 84307 in linked-code.bin. The two lengths above
preclude using that placement as a match for the probe's own callee.
Rust placements come from [core calls](../RE-002-node115-sysroot-call-link/),
[shared bindings](../RE-002-node115-sysroot-shared-bindings-link/),
[std tables](../RE-002-node115-std-table-link/) and
[allocation failure](../RE-001-node115-reserve-growth/).
Those placements were checked as recorded, without rebuilding those
separate projects. No credit is added for the dependency bytes.

### Profile control

The [prior allocator build](../RE-002-node115-native-libs-wave2-census/jemalloc061-stats-prof/)
uses stats and profiling together. Enabling both features restores the
four unequal extents. All 54 comparisons still pass, with 28,014/30,047
raw and 27,951/27,951 outside the same 524 fields. This is an alternative
build of those same targets. The compiler options and source are unchanged
apart from the two features. This test does not distinguish their individual
effects.

| Target | Profile VA | Raw equal |
|---|---|---:|
| 0x6355830 | 0x86fd0 | 186/194 |
| 0x63577f0 | 0x88f90 | 11851/12182 |
| 0x635a790 | 0x8bf30 | 11/11 |
| 0x635a7a0 | 0x8bf40 | 7792/7975 |
| 0x635de30 | 0x8f5d0 | 157/165 |

All nine profile leaves have matching extents. Together they match at
20,319/20,871 raw positions and 19,259/19,259 outside 403 four-byte
.rela.text fields (PC32, PLT32, GOTPCREL, GOTTPOFF and REX_GOTPCRELX).
The records preserve the actual profile bytes, relocation offsets, types,
symbols, values and addends. This last comparison tests where the changes
fall. It does not qualify all destinations.
These nine bodies stay outside the 54-function result.

### The fifth retain pass in the profile

The fifth pass has a separate caller. At 0x2be3ecd the GOT call via
0x64e7900 reaches [0x3be8660,0x3be8984). That caller passes the map
at tracker+0x120 and calls 0x3ed2e10 at 0x3be86a7. In the profile,
pending_prune::prune at 0x44db0 takes the map directly. Its PLT32
call at 0x44ddc selects the corresponding wrapper at 0x421e0.
The two outer callers differ and receive no credit for this edge.

| Target | Profile | Raw equal | Equal outside fields | Fields |
|---|---|---:|---:|---:|
| 0x3ed2e10 | 0x421e0 | 666/745 | 665 | 20 |
| 0x3d96e50 | 0x45520 | 996/1040 | 988 | 13 |
| 0x35c0cf0 | 0x40960 | 532/548 | 532 | 4 |
| 0x39139b0 | 0x44230 | 585/592 | 584 | 2 |
| 0x35bcbf0 | 0x40350 | 663/669 | 661 | 2 |
| 0x35aad30 | 0x3fba0 | 1879/1962 | 1870 | 23 |
| 0x3534340 | 0x3f0b0 | 895/949 | 893 | 14 |
| 0x3526e50 | 0x3eb30 | 584/648 | 584 | 16 |
| 0x352a690 | 0x3edc0 | 699/751 | 699 | 13 |

This joins the [five wrappers](../RE-001-agent-retain-family/) and
[removal path](../RE-001-pending-tree-35c0cf0/) to the same linked
maintenance implementation. The pending wrapper calls the loop at
field +0x21. In both halves of the loop the two lower_bound calls
(+0xe3, +0x2ac) use one implementation, whose jump table at 0x797c7c
corresponds to 0x269b0. Both loads select the same four instruction
boundaries. The two extractor calls (+0x12f, +0x2ef) share the
grow_one destination of the named-agent pass. The fold fields
+0x187 and +0x34a reach 0x3d3a760 and 0x42be0. The drop fields
+0x1bf and +0x35f reach 0x392ffe0 and 0x44480. Each pair of
destinations is shared with maintenance in its respective ELF.

The pending loop has a 52-byte LSDA. All eight ranges, all 13 calls
and both outcomes of each cleanup capacity test agree. The first
lower_bound and extractor calls use pads +0x3e4 and +0x3e6. They
conditionally free the address buffer and resume unwinding. The
second pair uses +0x37d and +0x384, which also move the remaining
56-byte rows and repair the length before resuming. The first fold
has no landing pad. The second fold shares +0x37f with the second
drop. The first drop at +0x1be reaches the same cleanup via +0x37b.
Both skip buffer release on that route.

These nine additional FDEs contribute 7,499/7,904 raw and 7,476/7,476
outside 107 fields to the profile comparison. With the original 54
there are 63 distinct FDEs, one raw and 62 qualified, 35,513/37,951
raw, 35,427/35,427 outside 86 PLT32, 221 PC32 and 324 GOTPCREL fields.
The two-root comparison rejects 38,834 mutations per build plus the
four-cell dispatch controls. It compares 100 target data addresses.
The pending path adds five sdallocx fields, bringing the number of
incoming dependency references to 61. The following dependency
comparisons remain separate.

### Thread-local allocator state

For the six GOTTPOFF relocations the verifier checks the relaxed
mov-immediate instructions against both PT_TLS layouts. Following the
[allocator placement method](../RE-002-node115-jemalloc-source-link/),
it locates the complete 2,632-byte probe initializer for _rjem_je_tsd_tls
as a unique suffix of .tdata in each ELF, SHA-256
`ec2736ce5e82ecfa3243a39ed99f7f132a629fc4fbb44dca647d70afca48d8b0`.
The target offset 0xd8 minus the aligned 0x1180 memory span gives
-0x10a8. The probe offset 0x20 minus 0xa98 gives -0xa78. Both spans
end at the end of .tbss. All six immediates agree, including the one
at 0x635de30+47 and 0x8f5d0+47. This supports the association of the
stripped target data with the probe symbol.

### Following all nine dependencies in the profile

[leaves.py](leaves.py) checks the other 397 destinations as well as
the six TLS operands. Its [two-build output](leaves.log) lists the
addresses, hashes and differing positions of each complete body.
The 61 calls in the 63-function comparison reach all nine leaves
including 35 references to sdallocx. Of the nine, only the 11-byte
rallocx wrapper is raw equal. Its jump at +1 resolves to do_rallocx
at 0x6350210 and 0x819b0. The other eight match outside checked
fields. The result is specific to the linked profile.

For the five jemalloc functions and two additional bodies the target
expectations come from the pinned [placement records](../RE-002-node115-jemalloc-source-link/linked-comparison.json).
Each probe reference is derived independently from .rela.text, the
symbol table, the PLT with JUMP_SLOT names or the TLS offsets above.
Local section addends must resolve to named functions of the same
FDE size. All observed jemalloc text and BSS pairs have respective
VA differences 0x62ce860 and 0x63dc740. File-backed objects compare
by contents, with RELATIVE pointers checked separately. The arena
configuration at 0x64da4b0 points to a 72-byte extent hook table at
0x64df1a0. Its nine entries resolve in order to the corresponding
probe functions through the table at 0x12a3a0. Two junk callbacks
also resolve. These are checks of static pointers, extents and roles.

The first six additional bodies include four Rust targets, the
sdallocx fallback and a writer of the shared BSS tables. The final
five are callees of those Rust targets.

| Target | Profile | Raw equal | Outside fields | Fields |
|---|---|---:|---:|---:|
| 0x167e9d0 | 0x327b0 | 1243/1265 | 1237 | 7 |
| 0x1680d00 | 0x33e90 | 45/53 | 45 | 2 |
| 0x5c78380 | 0x5ac70 | 7/9 | 5 | 1 |
| 0x5c9af00 | 0x73300 | 23/26 | 22 | 1 |
| 0x635c6d0 | 0x8de70 | 5843/5973 | 5685 | 72 |
| 0x63e8d90 | 0x11a530 | 947/962 | 942 | 5 |
| 0x1680e23 | 0x33fb3 | 12/20 | 12 | 2 |
| 0x1681020 | 0x34040 | 1444/1464 | 1444 | 5 |
| 0x1686260 | 0x34e30 | 84/84 | 84 | 0 |
| 0x5c78370 | 0x5ac60 | 7/9 | 5 | 1 |
| 0x5c812d0 | 0x63350 | 136/154 | 130 | 6 |

At 0x635de30+0x24 and +0x3a two relaxed LEAs resolve to
0x67277c0 and 0x6727a00. The probe symbols at 0x34b080 and
0x34b2c0 occupy 513 bytes and 232 eight-byte entries respectively.
The fast path bounds size at 4096 and indexes the first table by
(size+7)>>3, giving index 512 at the upper boundary. The resulting
byte selects a size in the second table. The tail jump field at
+0xa1 reaches 0x635c6d0. The initializer at 0x63e8d90 references
the second table at +0x1b7 and the first at +0x2d5. Across seven
allocator bodies the tables have 29 and 18 references respectively.
This links the prior [table analysis](../RE-001-node115-lu-tablefill/)
to this rebuild. The ELF does not supply their post-initialization bytes.

For Rust, the checker resolves 12 GOT references through RELATIVE
slots, five direct calls through .text section addends and a PLT
call to _Unwind_Resume. The call
from panic_nounwind_fmt at 0x1680d00+0x29 returns to the already
compared rust_begin_unwind endpoint. The 13-byte LSDA, indirect
personality and frame programs agree. The formatter data include
the 200-byte digit table at 0x46ea12, two 16-byte vectors and the
jump table at 0x46d76c. The latter is indexed after AND with 3 at
0x167ed47. All four signed cells and probe .rela.rodata entries
resolve to instruction starts at offsets 0x42e, 0x399, 0x432, 0x399
within pad_integral. The duplicated arm is retained. The panic
Location resolves to core/src/panicking.rs line 233 column 5.

Three calls from pad_integral reach the same raw-equal write_prefix.
The do_count_chars function reuses the two vectors at 0x455d90 and
0x455ff0 twice and loads 16 one bytes at 0x451220. The panic handler
closure at 0x5c812d0 uses two payload tables via fields +0x3a and
+0x6c. The 56-byte ranges at 0x64c31c0 and 0x64c3188 match the
probe at 0x124dd0 and 0x124d98 before pointer fixups. Each has
alignment 8, sizes 32 and 16 respectively. Only the first has a
drop pointer. Display, take_box, get and as_str slots in each table
resolve to matching FDE extents. The method roles are inferred from
the probe symbols. Shared drop and as_str implementations need not
retain payload-specific names. The log gives raw method comparisons
only, outside the body totals. Both calls to panic_with_hook resolve
to 0x5c9b316. The exception table at the closure agrees, including
the cleanup path at +0x7a whose +0x8e field relative to the closure
reaches the same sdallocx as the nonce loop.

Across these 20 distinct dependency FDEs, 30,110/30,890 positions
agree raw, 28,870/28,870 outside 505 four-byte fields. The latter
comprise 104 PC32, 238 PLT32, 12 GOTPCREL, 7 GOTTPOFF and 144
REX_GOTPCRELX. Twelve PC32 fields have a following immediate byte,
so the instruction ends five bytes past the field start. The log
gives that signed adjustment separately. Both links already carry
relaxed opcodes, which compare unmasked. Each body has equal CIE
and FDE programs after resolving address fields. Per build, 31,475
controls reject a bit change at each source byte, a change at each
target field and both one-byte extent changes on either side.

## Results and limitations

The 20 comparisons reuse dependency targets and add no registration
or gate credit. Of 85 distinct functions named in leaves.log, 65
have endpoint checks only in this pass. Arbitrary indirect dispatch,
runtime state, vtables, full data placement and a whole-component
denominator remain open. The [expiry caller](../RE-010-node115-agent-expiry-partial/)
still has a register allocation difference and two shifted LSDA ranges.
Next compare that complete caller with the same five retain passes,
including the protected-map lookup at 0x3ed26e0.
