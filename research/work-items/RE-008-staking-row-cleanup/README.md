# RE-008 #3928 · CStaking vector collection and cleanup

Staking on Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 86ffeffa87, the [constructor packet](../RE-008-staking-row-constructors/).
The comparator adapts the MIT [profile rows](../RE-008-staking-profile-rows/)
and [profile collector](../RE-008-staking-profile-collect/) experiments.
Can both constructors, their collectors and the shared allocation
path agree with #115 in one build using the inferred staking types?

## Observations

All addresses are ELF virtual addresses, ends exclusive.
The direct paths from CStaking at 0x182ac30 into the two constructors
are checked in records.json. Above 64 unique rows, 0x2d9e2f0 calls
0x23b2350 and 0x2da69a0 calls 0x23b79b0. The latter two bodies call
the collectors at 0x23b2366 and 0x23b79c6 respectively.

| Collector | Row bytes | Unsigned branch | memmove | Reserve | memcpy |
|---|---:|---|---|---|---|
| 0x22c8230..0x22c8398 | 40 | 0x22c827d | 0x22c8312 | 0x22c8348 | 0x22c836c |
| 0x22c7340..0x22c74b5 | 56 | 0x22c738c | 0x22c742c | 0x22c7463 | 0x22c747c |

When the iterator has advanced, each collector shifts the remaining
byte count right by three, then multiplies by the inverse of 5 or 7
modulo 2^64. At or above half the capacity rounded down, JAE takes
the memmove path. For a shorter nonempty remainder the call to
0x231e050 passes alignment 8 in ecx and width 40 or 56 in r8d.
The latter calls 0x231dc90 at 0x231e0af. Its four GOT references
select rallocx, realloc, mallocx and malloc in that order. The verifier
checks the widths, register setup, inverse constants and branch
destinations. It tests the count arithmetic one below, at and one
above the cut for capacities 2, 3, 64, 65, 66 and 1025.

The iterator destructor at 0x2823340 calls 0x277a530 at 0x28233fc.
The vector destructor at 0x2304a50 calls 0x2303500 at 0x2304afc.
Queue cleanup at 0x25014ec and 0x2501519 goes to 0x24ada40.
All three destination FDEs have 44 bytes. The first and last have
identical unplaced code, with JNO after NEG. The middle uses JO and
fails comparison under the first one's masks. All three load +24
and route the high-bit-only value to 0x2470ac0 with the pointer
advanced by 32. Zero returns. Positive small-map capacities reach
sdallocx with a 48-byte stride. The static flag and branch walk in
verify.py covers every instruction following NEG for each drop with
capacities 0, 1, 20, 64, 65, floor((2^63-1)/48) and 2^63.

## Implementation and comparison

The baseline builds the earlier probes, including the same two Rust
constructors. Their collector callees have 354 and 367 bytes. Adding
the reserve and shrink uses in context.rs retains the generic allocation
ABI and recovers the missing six bytes in each while preserving both
constructor bodies. The zero-sized, byte, 1025-byte and 32-aligned
types are compilation controls around the reserve size thresholds and
allocation alignments. No use of these specific types by CStaking is
inferred.

The six-unit build follows direct Rust calls and tail jumps, stopping
at unequal bodies. Of 35 distinct FDEs, one matches raw (0x26c83c0)
and 32 more match after placing 194 four-byte fields. For the 33,
9,199/9,949 bytes agree raw and 9,173/9,173 agree outside fields.
The two aliases at each insertion sort count once per VA. Positions,
source bytes, hashes, symbols, seven constants, GOT slots, 18 register
calls, FDEs and LSDAs appear in records.json. Each placement uses
the observed destination and ELF PC32, PLT32 or GOTPCREL addend -4.
Unwind checks place the CIE personality where present and compare
the FDE including padding and any referenced LSDA. Removing any mask,
moving a destination by one, truncating the body or flipping its first
byte fails the corresponding check.

Two negatives remain in this build. At 0x1d020b0 bulk push has 2,342
bytes against 2,375. At 0x2470ac0 the 845-byte BTreeMap drop has 14
unmasked differences, the move ordering at +67 and +500. Both negatives
are retained with complete source bytes.

## Separate bulk build

The second probe uses the same typed library, the control source
without queue insertion or reserve uses, and eight codegen units.
The BTreeMap constructor at 0x23b79b0 again matches outside fields.
Following its +0xd3 field at the call at 0x23b7a82 gives the same
bulk symbol as the six-unit build. All eight FDEs below now agree
after placement, including the 845-byte tree drop under the same
symbol. The tree's location at 0x642fba8 names navigate.rs line 600
column 48. The remaining seven constants match the withdrawal path.

| Start | Role inferred from Rust | Length | Raw equal | Fields |
|---|---|---:|---:|---:|
| 0x1d020b0 | bulk push | 2375 | 2242 | 34 |
| 0x26705e0 | next distinct pair | 527 | 519 | 2 |
| 0x2470ac0 | inner tree drop | 845 | 821 | 6 |
| 0x2823340 | vector iterator drop | 236 | 208 | 7 |
| 0x277a530 | pair drop | 44 | 36 | 2 |
| 0x1c57bb0 | optional pair drop | 63 | 56 | 2 |
| 0x1c54e80 | inner map drop | 43 | 36 | 2 |
| 0x1c5ba50 | deduplicating iterator drop | 128 | 106 | 6 |

The alternate build has 4,024/4,261 raw, 4,017/4,017 outside 61
fields and six register calls. The next call at 0x1d02263 reaches
0x26705e0. Cleanup calls at 0x1d0298f, 0x1d029bd, 0x1d029d5 and
0x1d029e2 select the last three rows in the table. Both 0x2823340
and 0x277a530 also qualify in the first build with identical source
bytes. The verifier checks this overlap explicitly. This separate
comparison does not raise the 33/35 result.

## Reproduction

Run from the repository root with rustc and Cargo 1.95.0, Python
3.12, Capstone 5.0.7 and pyelftools 0.33. The script uses the same
locked allocator, ThinLTO, v0 mangling, optimization level 3 and
overflow checks as the constructor packet. No captured binary or
compiled probe executes. Use fresh output directories.

```sh
p=research/work-items/RE-008-staking-row-cleanup
for d in clean-a clean-b; do bash "$p/build.sh" "$d"; done
python3 -B "$p/verify.py" work/clean-{a,b} >work/row-cleanup.log
cmp "$p/offline.log" work/row-cleanup.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Limits

No registration or gate changes. The comparison concerns existing
shared windows in the staking call context. Placements depend on
observed addresses. The four sort GOT pointees, allocation, panic
and unwind implementations remain external. Vtables and final link
layout remain open. The [HIP-3 reader build](../RE-007-node115-dex-registry-identity-batch-9/)
also registered the bulk loader as rust-alloc. Next isolate whether
the queue insertion and the bulk loader can share one partition
while preserving the two constructor extents.
