# RE-001 #3914 · Three agent maintenance insertion paths

Component l1-shared, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting point e63905d80d plus the [maintenance probe](../RE-001-agent-maintenance-3be7fc0/)
as submitted at 3edd6f0878. Can a single link reproduce the tree splits
below primary, named, link and pending insertions while preserving the
shared lookup and entry destinations?

**Partial identity evidence.** The same two builds reproduce all 13
selected bodies and their call relationships. The prior maintenance
comparison stopped at the loops and pending insert. This extends it to
the three recursive helpers, including the primary and named paths
converging on one helper. Existing standalone dependency and first-party
windows retain their owners. No registration, denominator or gate change.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0
(59807616e), Python 3.12, Capstone 5.0.7, pyelftools 0.33 and binutils 2.42.

```sh
D=research/work-items/RE-001-agent-tree-inserts
M=research/work-items/RE-001-agent-maintenance-3be7fc0
(cd "$M" && sha256sum -c MANIFEST.sha256)
out=$(bash "$M/build.sh")
python3 -B "$D/verify.py" "$out" >"$out/trees.log"
cmp "$D/offline.log" "$out/trees.log"
(cd "$D" && sha256sum -c MANIFEST.sha256)
readelf -Wr "$out/first/release/pending_prune"
for pair in 34bd400:34bdd9a 34bdda0:34be763 34d4d40:34d579e; do
  objdump -d -Mintel --start-address="0x${pair%:*}" --stop-address="0x${pair#*:}" artifacts/node/115/hl-node
done
```

The MIT Rust sources are main.rs and lib.rs in the maintenance packet,
with cadence.rs, the existing pending-prune Cargo.toml and Cargo.lock
pinned by its manifest. Two clean locked offline cargo rustc links use
Rust 2021, opt-level 3, ThinLTO, overflow checks, 16 binary codegen units
and --emit-relocs. Only static ELF readers inspect the binaries. Use
`--write` on verify.py to regenerate records.json and bodies.bin.

## Evidence

Addresses are ELF VAs with exclusive ends. The reader repeats the
maintenance comparison and follows its actual calls. The edges array in
[records.json](records.json) gives caller VA, displacement offset, callee
VA, linked caller and linked callee. Each body has a single FDE matching
the probe function symbol size. The caller 0x3be7fc0 remains unmatched.

| Path from the maintenance caller | Entry range | Recursive insertion range | Leaf / internal bytes |
|---|---|---|---|
| Primary via 0x3d97a90 and named via 0x3d97260 | 0x370e9c0..0x370ead5 | 0x34bd400..0x34bdd9a | 232 / 328 |
| Pending via 0x3900d60 | 0x370cdc0..0x370cedd | 0x34bdda0..0x34be763 | 368 / 464 |
| Links via 0x3d973d0 then 0x3900b00 | 0x3710f00..0x371102b | 0x34d4d40..0x34d579e | 456 / 552 |

Each recursive body loads the smaller allocation into edi once and the
larger twice. The three size pairs agree with eleven keys of 20, 32 and
40 bytes respectively plus node metadata and an extra twelve pointers
on internal nodes. Address, (address, deadline) and (address, address)
are inferred types supported by the independently built BTreeSet paths.
The identical 96-byte increment alone cannot distinguish these types.

The two primary calls at field offsets 0x214 and 0x2ab and the named
removal fold at 0x3d3a760+0x85 reach the same 0x370e9c0. Both named
predicate calls reach 0x3da7d60. Its query at +0x24 and the primary
and link queries all reach 0x4716520. That lookup calls the same
0x45927a0 hash writer checked under the pending map and reaches
0x3ed2380. Following call edges disambiguates equal-sized symbols.
The linked call to 0x3d83c80 also checks the named bucket drop.

## Comparison and controls

[offline.log](offline.log) gives 10,785 raw-equal bytes out of 11,470
and 10,778 of 10,778 outside 173 four-byte fields. All 13 bodies are
relocation-qualified. The totals count each address once within this
packet and overlap prior work. [bodies.bin](bodies.bin) contains full
linked bytes in record order. Each record stores both hashes and raw
difference offsets. The complete records and linked bytes agree between
builds. The verifier requires the previously recorded .text hash.

The fields are the complete .rela.text subset for each body, checked
against decoded references on both sides. PC32 data uses the actual
symbol plus addend. GOTPCREL checks imports or RELATIVE slots against
specific destinations. PLT32 checks code destinations and follows
_Unwind_Resume through its PLT slot. Both hash constants, four assertion
messages and nine Rust Location records include the exact bytes or full
rustc paths and coordinates. Four dependency locations use the specific
vendor suffixes checked by the named filter verifier, allowing different
build prefixes and the probe's indexmap-2.7.1 directory.

The eight plain CIEs and FDEs compare after the FDE length, CIE pointer
and initial PC. For five exception frames the CIE personality pointer
is resolved separately to 0x5cad7b0 and the linked rust_eh_personality.
The FDE range and instructions compare separately from the LSDA pointer.
Only 0x3da7d60 and 0x3d3a760 allow four extra trailing DW_CFA_nop bytes
in the linked FDE. All five LSDA headers and full call-site tables agree.
Each recursive table has 56 bytes after its four-byte header.

The comparator rejects 11,695 changes per build. These cover a one-bit
flip in every source byte, a changed target displacement for each field,
and extension and truncation of each side for each body. Redirecting a
masked field fails the destination check even if all other bytes agree.

## Limitations

The grow helper 0x43bc600 is 100 bytes versus 48 linked. Allocator
destinations 0x6355830 and 0x635de30 are 194 and 165 bytes versus 178
and 152. The import and symbol checks establish roles, leaving those
bodies, panic handlers, personality code, final dynamic resolution and
whole-program data and vtables open. The parent still differs in stack
layout and cleanup, both 938-byte iterator steps differ in block order
and the vacant map insertion is one byte short. Next isolate whether
additional vector instantiations restore the 100-byte grow helper
while retaining all three insertion paths in this same link.

## Follow-up · Restore vector growth in the same ELF

The preceding mismatch is specific to the first configuration. Starting
with the same Rust probe at 53767573c2, [growth.sh](growth.sh) adds
one separately referenced library function [reserve.rs](reserve.rs).
It calls Vec<Address>::reserve with a variable count. The maintenance
code, predicate and build flags are unchanged. This is a code generation
experiment. It does not establish that the original crate contained
this extra caller.

```sh
D=research/work-items/RE-001-agent-tree-inserts
out=$(bash "$D/growth.sh")
python3 -B "$D/verify.py" "$out" --growth >"$out/replay"
cmp "$D/growth.log" "$out/replay"
(cd "$D" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x43bc600 --stop-address=0x43bc664 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x43bd550 --stop-address=0x43bd639 artifacts/node/115/hl-node
```

Two clean builds retain all thirteen comparisons and add three more
within each linked image. Both calls at 0x3da7d60+0xd3 and +0x1bc
use slot 0x64e9588. The linked counterpart now reaches a 100-byte
grow_one. A third build changes only reserve to reserve_exact. Both
calls still share a slot but its target shrinks to 48 bytes. The
control's FDE and unmodified body are in [growth-records.json](growth-records.json).
The 48-byte body receives no aligned comparison.

* 0x43bc600..0x43bc664 doubles capacity with a minimum of four, sets
  alignment one and stride 20, and calls 0x43bd550 at 0x43bc635.
  On success it writes the pointer at +8 and capacity at +0.
* 0x43bd550..0x43bd639 checks multiplication overflow and compares
  the byte count against 2^63 minus alignment. For this caller the
  alignment is one and capacity after growth is nonzero. With zero
  previous capacity it reaches malloc through 0x64df480. With existing
  storage it reaches realloc through 0x64df588. The general aligned
  paths also resolve rallocx and mallocx at 0x64df580 and 0x64df590.
* The failure call at 0x43bc65e uses 0x64df498 and reaches
  0x141e264..0x141e279. The two error calls in 0x3da7d60 use the
  same destination. The 21-byte handler resolves capacity overflow and
  allocation failure independently.

[growth.log](growth.log) records 11,112/11,824 raw and 11,100/11,100
outside 181 fields with 12,069 rejected mutations per build.
[growth-bodies.bin](growth-bodies.bin) retains full source extents.
These totals include the thirteen repeated comparisons. The three
additional bodies have plain CIEs and matching frame instructions.
No additional registration or gate is requested. Allocator bodies and
error callees remain open. Next compare the 1,029-byte vacant insertion
in this configuration with the 1,030-byte FDE at 0x3ec7f10.

## Follow-up · Pending map insertion at 0x3ec7f10

Base 00fd6055ba. In the growth build the calls corresponding to
0x3ec7fe8 and 0x3ec824d were direct. Each takes five bytes versus six
on #115. The first difference is absorbed by a three-byte alignment
NOP versus two at 0x3ec7ffe. The second leaves an extent of 1,029
bytes. [stage.rs](stage.rs) adds a separate library caller of
IndexMap::insert on the pending map. This exercises the corresponding
bucket growth and rehash machinery across the crate boundary.

```sh
D=research/work-items/RE-001-agent-tree-inserts
out=$(bash "$D/vacant.sh")
python3 -B "$D/vacant.py" "$out" >"$out/replay"
cmp "$D/vacant.log" "$out/replay"
(cd "$D" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3ec7f10 --stop-address=0x3ec8316 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x43bbe90 --stop-address=0x43bbef4 artifacts/node/115/hl-node
```

Two clean builds reproduce the same records. The maintenance caller
references the entry helper at field offset +0x330 in #115 and +0x335
in the probe. Inside 0x3ec7f10..0x3ec8316 both calls now use GOT slots.
All 954 bytes outside 19 fields agree. The full 44-byte LSDA agrees,
including 35 bytes of call sites. The linked FDE has four extra
DW_CFA_nop bytes. PC32 checks cover the hashbrown-0.15.2 path suffix,
line and column including both references to line 88. GOTPCREL checks
bind the two calls to 0x3ee2470 via 0x64e63d0 and 0x43bbe90 via
0x64e63c8. The latter loads alignment 8 and stride 56 and matches
92 of 92 bytes outside two fields. This supports a 56-byte pending
bucket, distinct from the address vector with stride 20.

The verifier repeats the sixteen growth comparisons on this build.
The two growth helpers reach the same linked finish_grow at 0x31a00.
The two direct calls inside the insertion use a second linked copy
at 0x3b990. Both match the same 233-byte target at 0x43bd550 outside
four allocator fields. The verifier requires distinct compiled addresses
and common allocator slots. Count 18 distinct target bodies in this
selection. The duplicate remains a link layout difference.

[vacant.json](vacant.json) records the 16 earlier placements and hashes,
the three additional source bodies including the twin, raw differences,
fields, frames and two remaining child mismatches. [vacant.log](vacant.log)
shows 1,400 additional rejected changes per build using the same controls.
The rehash target 0x3ee2470 remains 1,953 bytes versus 1,954. Cleanup
0x392ffe0 agrees at 811 of 849 raw positions. Next compare the rehash
allocation calls and the cleanup instruction order. The existing
[wave 21 placement](../RE-002-node115-indexmap-wave21-unique-link/)
retains its registration. No new byte or acceptance credit.

## Follow-up · Both reserve_rehash destinations

Base d86b88866c. [rehash.sh](rehash.sh) keeps the pending insertion
sources and uses two codegen units for the pending_prune library, with
the binary still explicitly at sixteen. Only the temporary Cargo release
profile changes. The original private build settings remain unknown.

```sh
D=research/work-items/RE-001-agent-tree-inserts
out=$(bash "$D/rehash.sh")
python3 -B "$D/rehash.py" "$out" >"$out/replay"
cmp "$D/rehash.log" "$out/replay"
(cd "$D" && sha256sum -c MANIFEST.sha256)
nm -S "$out/first/release/pending_prune" | grep '14reserve_rehash17'
```

In the preceding build, the two helpers measured 1,087 and 1,954 bytes.
In this build they measure 1,084 and 1,953. [rehash.json](rehash.json)
traces the four maintenance wrappers and the separate pending sweep
wrapper to slot 0x64ea660, resolving to 0x3edbd80..0x3edc1bc.
The five linked symbols are aliases at 0x32380. Five separate GOT slots
resolve to that one address. The original slot layout remains different.
The insertion at 0x3ec7f10+218 (decimal displacement offset) uses
0x64e63d0 to reach the distinct 0x3ee2470..0x3ee2c11.

[rehash.bin](rehash.bin) holds both complete linked functions. Their
76 fields resolve through the two ELF images, including the 16-byte
0x80 mask, both panic literals, vendor Location records, imports,
allocator and panic slots and direct calls to local cleanup functions
with section-relative addends. Location comparison uses dependency name,
relative source path and exact line and column. Both CIEs, instruction
programs and LSDA tables (64 and 76 bytes) agree after the same pointer
checks and four additional trailing DW_CFA_nop bytes for the longer
linked function. Both builds reject 3,121 further mutations using the
same per-byte, destination and boundary checks.

[rehash.log](rehash.log) includes the earlier eighteen distinct targets
recomputed in these two links. For twenty target bodies, 14,903 of
15,991 positions agree raw and all 14,879 outside 278 fields agree.
This replaces the earlier selection for this configuration. No pooling
across builds, extra window or gate change. The [independent hashbrown
placements](../RE-002-node115-hashbrown-reserve-link/) remain registered.

Both functions call the same prepare_resize guard at 0x3ddd030 twice
and the same rehash_in_place guard at 0x3ddcee0 once. The former is
162 bytes versus 160 and the latter is 286 on both sides. Only their
roles, shared destinations and extents were checked here. Next compare
the guard bodies and the still unmatched pending tree cleanup under
this profile. The maintenance parent remains open.

## Follow-up · Shared resize and in-place cleanup under one allocator

Starting with 762a299286, can both reserve paths reach both matching
guards in the same maintenance executable? The [standalone raw table
placement](../RE-002-node115-hashbrown-raw-link/) already owns the guards.
This check starts at the application retain and insertion sites and keeps
the prior twenty comparisons in the same two links. No new registration.

```sh
D=research/work-items/RE-001-agent-tree-inserts
out=$(bash "$D/rehash.sh" --allocator)
python3 -B "$D/rehash.py" "$out" --allocator >"$out/replay"
cmp "$D/allocator.log" "$out/replay"
(cd "$D" && sha256sum -c MANIFEST.sha256)
nm -S "$out/first/release/pending_prune" | grep -E 'prepare_resize|rehash_in_place'
```

The controlled change enables hashbrown 0.15.2's allocator-api2 feature
with the repository's vendored 0.2.18 and [Cargo lock](allocator.lock).
The default replay above retains the 160-byte negative result with
hashbrown's internal Global. In the allocator build the symbol names
allocator_api2's Global. The zero-size deallocation check is present
at node VA 0x3ddd075 and linked VA 0x327d5 (`48 85 f6 74 22`).
A zero size branches to the pop/return at 0x3ddd09c. Otherwise the
tail jump at 0x3ddd096 resolves via 0x64df4a0 to 0x635de30.
This distinguishes the two tested feature sets here. The original
feature graph and exact allocator version remain unknown.

Both 0x3edbd80 and 0x3ee2470 call 0x3ddd030..0x3ddd0d2 twice and
0x3ddcee0..0x3ddcffe once. The linked counterparts at 0x32790 and
0x32670 have identical CIE and FDE programs after excluding the FDE
header through initial location. Neither guard has an LSDA. All 21
disp32 fields resolve to the corresponding panic locations, overflow
helpers or sized deallocator in both ELFs. The guards agree at 365/448
raw positions and 364/364 outside those fields. Their 477 rejected
mutations per build include every linked byte, one redirect per target
field and four length changes per body. See [records](allocator.json),
[compiled bodies](allocator.bin) and [offline output](allocator.log).

The resulting 22 distinct targets have 15,270/16,439 raw equal positions
and 15,243/15,243 outside 299 fields. This selection counts each shared
guard once. The allocator body itself differs in extent (165 vs 152).
The pending tree cleanup, iterator steps, maintenance parent, final GOT
layout and whole component identity remain open. Next test the iterator
branch layout while preserving these shared destinations.
