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
