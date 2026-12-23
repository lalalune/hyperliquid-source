# RE-008 #3928 · CStaking withdrawal and delegation map construction

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison on source base 25c55fd3c2. Can one Rust build reproduce
both shared foundation constructors called by the CStaking readers?
This replaces the unequal extent 0x2da69a0 in the foundation shard in place
(on 2026-12-22 0x2d9e2f0 already had an equal-length body from
RE-001-node115-m-foundation-a, whose window stays).
The original [negative comparisons](../RE-008-staking-sorted-rows/)
remain reproducible. No new staking window or acceptance change.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Cargo 1.95.0, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
The sorted-rows build checks the original L1Map digest. Since 59acb350b5
changed L1Map::remove, build.sh stages just that source file from Git
commit 25c55fd3c2f99d70984c6934ba8aa517ee2ea7c7 under work/ and keeps
the locked allocator crate from the checkout. This requires that commit
in local history and leaves the live base source untouched.
Choose two fresh work directories. No captured code executes.

```sh
p=research/work-items/RE-008-staking-row-constructors
for i in a b; do bash "$p/build.sh" "row115-$i"; done
python3 -B "$p/verify.py" work/row115-{a,b} >work/row115.log
cmp "$p/offline.log" work/row115.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only for regeneration add `--write` to the verifier, then run
`python3 -B "$p/register.py"` and `make catalogue`. The registrar uses
tools/byte_windows_io.py to replace the two original IDs without
reassigning any owner or removing the earlier evidence pins.

## Evidence

All addresses are ELF VAs. The verifier decodes each E8 from its
enclosing FDE and checks the source STT_FUNC, relocation sites and
unwind records on both builds. The calls from 0x182ac30 follow the
[existing CStaking attribution](../RE-008-staking-cstaking-map/).

| Row | Direct call sites in order | Constructor [start, end) | FDE | LSDA |
|---|---|---|---|---|
| Withdrawal | 0x182b9a5, 0x1b9b9d6, 0x1962665, 0x279775c | 0x2d9e2f0..0x2d9e48f | 0x11a0f78 | 0x27fcac |
| Delegation | 0x182b7ab, 0x1ad4b30, 0x1bbbe15, 0x27b2346 | 0x2da69a0..0x2da6beb | 0x11a24bc | 0x2807e8 |

The [user_to_delegations reader](../RE-001-node115-user-delegations-2813ce0/)
also reaches 0x2da69a0 at 0x2813eb2. It calls both 0x2303500 and
0x277a530. The constructor's cleanup at 0x2da6bbc calls 0x2303500.
The same-length 0x277a530 fails the masked comparison.

The r12 comparisons split the 0–1, 2–20 and 21+ sort paths. Distinct
keys select VecDeque at 64 and BTreeMap at 65. The withdrawal duplicate
test branches back on any differing time word. Delegation duplicate
cleanup tests the inner map with NEG at +0xc8. JO takes the tree arm,
and JAE skips a zero allocation. The verifier checks instruction
operands and bytes statically. These are control-flow boundaries.

## Implementation and comparison

The baseline script builds the locked allocator and reproduces the
earlier bodies with 16 codegen units. The new types crate uses the same
array_windows variant of the reconstructed node115-base L1Map. The
nested value now models locked_until and wei following the separate
reader evidence. Its 48-byte inner row, 56-byte outer row, 40-byte
queue row and 32-byte withdrawal are compile-time layout checks. Names,
exact types and the original compilation partition remain inferences.

Both new builds use ThinLTO, six codegen units, optimization level 3,
overflow checks, v0 symbols and a disabled linker. The positive probe
also instantiates an insertion into the same withdrawal map. Removing
that caller alone reproduces both old bodies byte for byte, including
the extra queue unwind path. This experiment establishes sensitivity
to build context. It does not identify the original caller or flags.

| Constructor | Control | Source and target | Raw equal | Outside fields | Fields |
|---|---:|---:|---:|---:|---:|
| Withdrawal | 453 | 415 | 377 | 375/375 | 10 |
| Delegation | 589 | 587 | 529 | 527/527 | 15 |

Zero raw-equal functions and two relocation-qualified functions out
of two. Each field is an actual four-byte PLT32 or GOTPCREL relocation
with addend -4. The verifier checks the operand boundaries, pairings
and slot pointees, then evaluates each displacement against the recorded
target layout. All 1,002 bytes agree after placement. Shortening a
body, flipping its entry or omitting any mask fails the comparison.
Changing any placed field fails full equality.

Both CFI streams and LSDA bytes agree. The common 32-byte CIE at
0x103d604 agrees outside its single PC32 field at +19. The object
references DW.ref.rust_eh_personality with a pointer relocation to
rust_eh_personality. The native slot 0x64efa28 points to 0x5cad7b0.
The raw records and exact helper results are in census.json and
offline.log, with compiler output in bodies.bin and helpers.bin.

## Results and limitations

Twelve of 13 direct Rust helper bodies qualify, including all six
withdrawal callees. These twelve have 2,747 raw equal bytes of 2,963
and 2,735 equal outside 57 fields. Only 0x26c83c0 agrees raw throughout.
The 845-byte tree destructor at 0x2470ac0 differs in 14 unmasked bytes.
At +0x43 and +0x1f4 the compiler moves zero to eax before copying rbx
to rdi. Native code reverses that order. Neither sequence was reordered
for credit. No helper or twin receives additional coverage.

External unwind, allocator, sort and panic destinations are observed
bindings. Final link placement, personality code, transitive helpers,
data, vtables and the whole component remain open. Next compare the
tree destructor with the existing 48-byte map-pair build context.
