# RE-008 #3928 · What does end_block save at staking +0x150?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 554c7cfaf056f416925a4ce80f12731772c29c8c. Static analysis only.
All addresses are ELF VAs, ranges half open.

## Observations

[Batch 22](../RE-008-node115-staking-identity-batch-22/) left the
call at 0x3c3fb29 as a pending-release contract. Inside the end_block
FDE [0x3c3f780,0x3c403f7), 0x3c3fb1f passes r14+0x150 and r12 to
[0x420bba0,0x420bdc0), FDE 0xe89900. The later lea at 0x3c3fe0b
saves r14+0x180 at rsp+0x198. At 0x3c40170 this becomes the receiver
for removal at 0x39038f0. The loop steps through 20-byte keys.

At 0x420bbb5 the signed minimum word selects the tree. Its rightmost
edge uses the count at +0x16a and children at +0x170. The ring path
at 0x420bcb4 uses (head + length - 1) modulo capacity with stride 32.
Both empty paths reach 0x420bcfa. With a last row, +0x28 plus the
last key saturates on carry. The unsigned branch at 0x420bcf4 returns
early strictly below this deadline, before any trimming.

The nonempty set path reads root +0x30, height +0x38 and length +0x40.
The call at 0x420bd15 clones a subtree via 0x3926e50. Empty sets take
the two zero stores at 0x420bd1c. Insertion at 0x420bd3b targets
0x3ce1720 with the incoming round and clone. The comparison at
0x420bd56 and loop at 0x420bd70 pop through 0x3ceb040 until length
at +0x18 is at most +0x48. Both displaced values and evicted rows
call 0x392ea10 with the payload at result+8 and result+16 respectively.

## Interpretation and implementation

The call records a round-indexed copy of the current jailed signer set
before the retirement loop. In particular, 0x150 + 0x30 = 0x180.
The model puts period at staking +0x178 and retention at +0x198.
The word at +0x170 is opaque. Roles and types are inferred from the
caller, the two map paths and the shared helper destinations in the
[ABCI record](../RE-009-node115-abci-history-record/) and
[pop_first](../RE-009-node115-abci-history-pop-first/) packets.
The adjacent epoch policy at staking +0x70 is separate.

[probe.rs](probe.rs) adapts the MIT ABCI history layout and batch 22
deadline check. Its insert and pop models serve the called interfaces
and tests. The extra drop consumer keeps the set destructor out of line.
Only Tracker::record is claimed. Compiling an rlib in the initial trial
gave 560 bytes. The bin compilation with a checked deadline and saturating
fallback reproduces both conditional moves and direct internal calls.
No target bytes enter the build.

## Comparison and limits

One new first-party staking FDE, 516/544 raw equal, 544/544 after placing
five PLT32, one PC32 and one GOTPCREL field. No masks. Each signed field
is destination minus field VA minus four. [census.json](census.json)
retains the object bytes, target-equal placement, fields, symbols, hashes,
caller bytes, CIE and FDE. The CIE agrees in full. FDE range, augmentation
and instructions agree after checking the target links separately and
excluding the first 12 bytes. No LSDA or observed vtable call. The only
complete same-destination placement among equal-length FDEs is 0x420bba0.

The PC32 reference resolves to 0x646f278. Its 24 bytes, path relocation
to 0x4449e9 and source path agree with btree/map.rs line 306 column 46.
GOT 0x64df830 resolves to 0x1680c10. The unwrap routine is unverified.
In this build clone, insert, drop and pop measure 944/968, 598/1059,
698/845 and 345/686 object/target bytes. No helper or twin credit.
Exact helper behavior, integrated layout and staking denominator remain
open. No gate change. Next compare the history insert at 0x3ce1720 with
the shared foundation implementation.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
GNU binutils and rustc 1.95.0 (59807616e). No external Rust dependencies.
The checker saves the exact rustc arguments, compiles twice with 16 codegen
units, opt-level 3, PIC and overflow checks, and uses a no-op linker to
inspect the objects. Only the separate independent Rust tests execute.

```sh
p=research/work-items/RE-008-staking-jailed-history-420bba0
mkdir -p work
python3 -B "$p/census.py" >work/jailed-history.log
cmp "$p/offline.log" work/jailed-history.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x420bba0 --stop-address=0x420bdc0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c3f780 --stop-address=0x3c403f7 artifacts/node/115/hl-node
```

[Results](offline.log) include 17,280 cases with a widened deadline oracle,
6,480 wrapped inputs, tree depths, equality, duplicate rounds, overflow,
empty and nonempty sets, zero retention and clone independence. These
check the model. The checker also rejects a shifted window, both wrong
lengths, one bit flipped at each byte and all seven shifted destinations.
Skipping equality first differs at +341 despite equal extent. Trimming
at equality gives 534 bytes. Both mutants are compiled only.
