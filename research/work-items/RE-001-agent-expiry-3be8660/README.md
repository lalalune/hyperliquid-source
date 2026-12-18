# RE-001 #3914 · Pending agent expiry at 0x3be8660

Component l1-shared. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One first-party FDE, [0x3be8660,0x3be8984), 804 bytes.
Two independent six-unit links give 749 raw equal positions and
744/744 equal outside 15 verified disp32 fields. Both also reproduce
the complete LSDA. One relocation-qualified body, zero raw-equal
and zero unmatched in the one-body selection. No gate change.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12, Capstone 5.0.7,
pyelftools 0.33, GNU binutils 2.42. From the repository root run

```sh
D=research/work-items/RE-001-agent-expiry-3be8660
(cd "$D" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$D/build.sh")
python3 -B "$D/census.py" "$tmp" >"$tmp/replay"
cmp "$D/offline.log" "$tmp/replay"
objdump -d -Mintel --start-address=0x3be8660 --stop-address=0x3be8984 artifacts/node/115/hl-node
objdump -dr -Mintel --start-address=0x48940 --stop-address=0x48c64 "$tmp/first/6"
objdump -dr -Mintel --start-address=0x44e60 --stop-address=0x45184 "$tmp/first/5"
objdump -d -Mintel --start-address=0x4715f30 --stop-address=0x4716066 artifacts/node/115/hl-node
objdump -dr -Mintel --start-address=0x46170 --stop-address=0x463f7 "$tmp/first/6"
```

Use --write to regenerate census.json and bodies.bin. The latter is the
unmodified linked sweep symbol. To register on the base after checking
for overlapping work, run `python3 -B "$D/register.py"` and `make catalogue`.
The registrar places just the caller in fp-l1-shared.

## Implementation and comparison

The MIT Rust source adapts the [maintenance probe](../RE-001-agent-edges-3900d60/)
and the earlier [expiry reconstruction](../RE-010-node115-agent-expiry-partial/)
on base 38d9142afe with the lane's maintenance changes. The build reuses
the [pending manifest](../RE-001-node115-l1shared-low-pending-prune/probe/)
and [allocator lock](../RE-001-agent-tree-inserts/allocator.lock), the
cadence module from src/node115-base, indexmap 2.7.1, hashbrown 0.15.2,
chrono 0.4.38 and tikv-jemallocator 0.6.0 with stats and profiling.
ThinLTO, overflow checks, opt-level 3, two library codegen units and
--emit-relocs. Both empty build directories compile five binary units
and then six from identical sources. A third link adds the separate
admission function in lookup.rs to the six-unit build. No captured or probe executable runs.

The harness now uses Key<20> for the nonce rows as well as the reverse
map, and calls prune on the pending map. It retains users of nonce
removal and protected-map insert and lookup. The set traversal extracts
deadlines less than or equal to now. The reverse link is removed for
every expired address. Nonces are removed only for an address absent
from the protected map. The protected value is a 64-byte layout stand-in.
Names, source grouping and choice of compiler units are inferred.

## Evidence

All addresses are ELF VAs. The call at 0x2be3ecd goes through the
RELATIVE slot at 0x64e7900. In the callee, rdi advances by 0x120 to
the pending map. The wrapper call at 0x3be86a7 selects 0x3ed2e10.
At 0x3be8705 rbp receives the protected entries pointer. At 0x3be872c
r13 takes the address of the 20-byte stack key. In the one-entry path,
0x3be8880 and 0x3be888e load the protected key at rbp+0x48 and
rbp+0x58. The zero-length path bypasses hashing. The longer-map path
uses 0x4717440 and 0x3ed26e0. Both hash calls reach one body even
though their six-unit relocation symbols differ. All three dying_next
calls reach one body as well.

| Binary units | Sweep VA | Raw | Outside target fields | Nonce call offset | LSDA rows 1 and 2 as start,length |
|---|---|---:|---:|---:|---|
| 5 | 0x44e60 | 612/804 | 609/744 | 615 | 224,396 and 620,111 |
| 6 | 0x48940 | 749/804 | 744/744 | 613 | 224,394 and 618,113 |

The five-unit build exchanges rbp and r13, moving two calls by two
bytes. Its result against target field offsets is diagnostic only.
It reproduces the [prior exception counterexample](../RE-001-node115-l1shared-low-expiry-unwind/).
Six units restore both register assignments and place the call ending
the protected range at +618. All six decoded call-site records and
44 LSDA bytes agree with #115. The verifier resolves the CIE personality
via RELATIVE and compares CIE and FDE programs with address fields
excluded. It keeps both raw records. No register, padding, frame size
or internal branch normalization is used for the caller.

[offline.log](offline.log) lists the 12 PLT32 and three GOTPCREL
operands, including the _Unwind_Resume import, sdallocx and two
panic_in_cleanup calls. Each disp32 must have a matching instruction
and relocation, the right callee and a signed encoding resolving on
both sides. The verifier rejects 804 individual linked byte changes,
15 target redirects, four one-byte extent changes and 15 omitted fields.
[census.json](census.json) retains the negative body, both sets of
field offsets, hashes, raw differences, control results and endpoints.

## Nonce removal

Nine distinct non-import callees have matching extents. Their raw
counts are endpoint checks only. At field +0x266 the 310-byte target
0x4715f30 has a [separate placement](../RE-002-node115-indexmap-wave21-erase-link/)
at linked-code.bin+4048. Here it corresponds to the 647-byte 0x46170.
The independent drop_nonce accessor adds 0xd8 and jumps to that same
probe symbol. Both paths call the same erase_index and sdallocx as
their respective parents. The target calls the hash wrapper at +0xc6
while the probe calls Hasher::write at +0x11e, consistent with
inlining. The nested swap_remove_full edges also differ in placement.

### Admission variant

Retaining one additional function that appends a nonce through
entry().or_default() changes code generation again. Sweep never calls
that function. Its six-unit caller at 0x49850 is 744/804 raw equal
and 744/744 outside the same 15 fields. The exception table still
agrees. The set cleanup call now relocates via .text plus an addend,
resolving to drop_in_place for BTreeSet<Key<20>>. The new removal
wrapper calls the exact hash and erase destinations used by sweep.
The following comparisons use only this third link.

| Target VA | Linked VA | Raw | Equal outside fields | Fields |
|---|---|---:|---:|---:|
| 0x4715f30 | 0x46f40 | 294/310 | 290/290 | 5 |
| 0x3ed5ab0 | 0x442e0 | 739/806 | 738/738 | 17 |
| 0x3ee6e80 | 0x44880 | 269/300 | 268/268 | 8 |

The first body's +0xd9 calls the second, whose +0x3b calls the third.
The 300-byte find is selected through that call. The +0xc6 hash
reference in the first body now reaches 0x4717440 and 0x478e0.
All 30 fields across the three bodies resolve through the actual
.rela.text inventory. Panic paths compare source suffix, line and
column, including hashbrown raw/mod.rs lines 88, 89 and 1886 and
indexmap map/core.rs lines 59 and 75. The literal at 0x7be695 is
the 15-byte string "index not found". Frame programs and exception
tables agree after pointer resolution and four extra trailing zero
DW_CFA_nop bytes in the probe wrapper FDE. These three matches reject
1,458 body, field and extent mutations per build.

### Shared maintenance implementation

In that same admission link the 1,684-byte maintenance caller
0x3be7fc0 maps to 0x491a0 with 1,560 raw and 1,560/1,560 equal
outside 31 fields. Its 96-byte LSDA and frame programs agree.
The pair and single-address cursors at 0x39052e0 and 0x39094e0
map to 0x4a6e0 and 0x4a330 respectively. Each has 906/938 raw
and 906/906 outside eight fields. The +0x537 and +0x5b7 fields in
maintenance select the same single-address cursor as +0xe7, +0x2b7
and +0x307 in sweep. Both callers also share 0x3935f50 at 0x49cb0
and 0x4717440 at 0x478e0. The program checks all three additional
bodies including their CIE, FDE and exception records. It rejects
3,619 further mutations. The three caller builds are alternatives.

### Reverse-link and protected-map lookups

The +0x20e protected lookup in sweep reaches 0x3ed26e0. Its
eight fields resolve to the same four Locations and panic destinations
as the nonce lookup, with different operand offsets. Reverse removal
calls 0x3ed4360 at +0x1b7. Its +0x3b reaches a different find
specialization, 316 bytes versus 300 for nonce removal. The shared
hash wrapper calls the raw-equal writer at +0x75. The 139-byte drop
calls the single-address cursor at +0x77.

| Target VA | Linked VA | Raw | Equal outside fields | Fields |
|---|---|---:|---:|---:|
| 0x3ed26e0 | 0x42ca0 | 258/290 | 258 | 8 |
| 0x3ed4360 | 0x44000 | 667/734 | 666 | 17 |
| 0x3ee6fb0 | 0x44740 | 284/316 | 284 | 8 |
| 0x3ec5d20 | 0x41c50 | 323/371 | 323 | 12 |
| 0x4717440 | 0x478e0 | 360/363 | 359 | 1 |
| 0x45927a0 | 0x46800 | 471/471 | 471 | 0 |
| 0x3935f50 | 0x49cb0 | 135/139 | 135 | 1 |

In total the admission link compares 14 distinct bodies, one raw,
13 field-qualified only and zero unmatched. The 7,916/8,464 raw
positions include 7,908/7,908 outside 139 fields. The checker rejects
8,659 body, field and extent mutations plus 15 sweep mask omissions.
This scope includes sweep once.

## Results and limitations

The registration uses only the six-unit caller without admission.
The third link and the already registered dependencies receive no
additional credit. Full transitive callees, data placement, exclusive
ownership, the component denominator and whole-ELF identity remain
open. Next check the 0x3ed2e10 pending wrapper and its retain loop
in this same admission link, then the remaining maintenance passes.

The previous expiry regression test rejected any overlapping window.
Its test_not_registered failed on this new registration. The registration
assertion now requires this exact independent body and continues to
reject the archived partial source. The original probe, records, archive
and all checks of the register mismatch remain unchanged.
