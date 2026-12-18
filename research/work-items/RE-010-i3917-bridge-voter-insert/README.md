# RE-010 #3917 · How the finalized-vote tracker constructs a vacant entry

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. The bridge tracker calls a foundation helper.
Source baseline ba7c4626f7. No additional window or gate claimed.

## Evidence

The direct calls at 0x368ce2a and 0x368ced5 inside
[the finalized tracker](../RE-010-i3917-bridge-finalized-flow/) both reach
0x3cdf6b0. FDE 0x124ed3c covers 0x3cdf6b0..0x3cdfa94. The earlier
[location analysis](../RE-001-node115-loc-edge-3cdfa63/) identified
base/src/l1_map/entry.rs. The earlier tracker probe built an insert of
1,122 bytes against 996. Here the independent
[foundation rebuild](../RE-001-node115-foundation-l1map-insert-inlined/)
adds a single instantiation for a 32-byte array key and unit value.
Its complete Rust symbol is 1,002 bytes.

The six extra bytes occur before the ring arm at +0x28d in the node,
+0x293 in the probe. For example, at 0x3cdf927 the node forms R14+24
in RAX and later advances R14 by 16. The probe saves R14+16 in R8,
advances R14 by 24, then restores the saved value to R14. Both
implementations merge the key words into a 64-byte stack object.
[records.json](records.json) retains the instructions with bytes and
the transfer results. The table uses incoming registers at the start
of each path. K0 through K3 are consecutive eight-byte reads from
the incoming R14. The first word is also the operand of the zero test.

| Start | Stack words in increasing address order from RSP+16 |
| --- | --- |
| 0x3cdf920 | RBP+8, K0, K1, K2, K3, 0, 0, R12 |
| 0x3cdf923 | RBP+8, K0, K1, K2, K3, R15, 0, R12 |
| 0x3cdf947 | 0, RBP, RDX, K0, K1, K2, K3, R12 |

The empty tree edge enters at +0x270. The exhausted descent jumps
from +0x3a7 to +0x273, preserving R15. The ring miss falls through
at +0x297. These names are inferred from the Rust control flow.
The evaluator follows the internal jump to the common stores and
checks each ordered read, eight stack writes, test operand, RSP and
six callee-saved registers. The other 23 jumps require equal opcode
bytes and corresponding instruction destinations. Offsets increase
by six from +0x28d onwards. Outside the differing materialization
blocks the remaining instruction bytes agree except for jump
displacements and eleven four-byte object RELA fields. No alignment
score, padding, or byte replacement is used for the unequal bodies.

## Calls, data and exceptions

The six direct Rust helper symbols were extracted from the same
compilation. Lengths are bytes. Equality here requires the complete
extent, equal bytes outside the compiler's four-byte RELA fields,
resolved references and equal exception table bytes where present.

| Node VA | Interpretation | Node | Probe | Result |
| --- | --- | ---: | ---: | --- |
| 0x3dc54a0 | Collect tree rows into a vector | 625 | 625 | Equal outside 14 fields |
| 0x3911120 | Consume a tree row | 938 | 958 | Unequal |
| 0x4552770 | Search a ring | 459 | 459 | Equal outside 5 fields |
| 0x388cc70 | Build a tree from a ring | 403 | 402 | Unequal |
| 0x370a420 | Insert a vacant tree entry | 285 | 285 | Equal outside 6 fields |
| 0x454ab30 | Insert into a ring | 254 | 253 | Unequal |

The remaining references select memcmp at slot 0x64dfb50, the
20-byte bounds message at 0x7c624d, the location 64:17 at 0x647dc88,
the panic slot 0x64df770 and the unwind stub 0x63f0a50. The 24-byte
exception table at 0x300124 protects offsets [256,267), including
the call at +262. The landing pad at 0x3cdfa75 and the probe pad
both start 31 bytes before the end. The landing offset and final
range length differ by six. The raw tables are retained.

## Reproduce

From the repository root, with Python 3.12.3, Capstone 5.0.7 and
rustc 1.95.0 (59807616e) on Linux x86-64 run

```sh
p=research/work-items/RE-010-i3917-bridge-voter-insert
python3 -B "$p/check_insert.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3cdf6b0 --stop-address=0x3cdfa94 artifacts/node/115/hl-node
```

Add `--write` to regenerate records and [body.bin](body.bin).
Two clean scratch copies use the original Cargo.lock, vendored dependencies,
offline release, 256 codegen units, overflow checks, ThinLTO, v0 symbols
and saved objects. The probe image uses the foundation reader's ET_REL
convention of zero relocation fields. No node bytes are used to build it.
Only the appended Rust tests execute. [offline.log](offline.log) includes
their results and the replay summary. Tests cover an empty tree, 31/32
demotion, wrapped-ring hits at 64, promotion on a miss, and keys
differing only in their last byte. The comparison rejects truncation,
a missing relocation, eleven redirected references, four jump changes,
eight stack displacement changes and two landing changes. The other
996-byte FDEs 0x2dc4330 and 0x4dd0ad0 have distinct +195 destinations.
Neither is counted.

The transfer check assumes valid inputs and stable memory. It does not
prove arbitrary caller-saved register or flag equivalence. Nominal key
type, the compiler's original module layout, transitive helper behavior,
personality, frame program, vtables and whole-node linkage remain open.

## Following promotion through the separate library

The 402-byte direct build calls the large sort with E8. In node
#115 the call at 0x388cdcc goes through slot 0x64e5860. This is
the same distinction seen in the
[foundation promotion packet](../RE-001-node115-foundation-map-promotion/).
The existing twin of 0x23b6620 left its destinations unverified.
Here a second build keeps a static insertion pointer in a module for
each layout in a separate rlib. The comparison follows the compiler's
32-byte key and unit insertion symbol to its promotion and four children.
It never substitutes the other twin's operands.

Run `python3 -B "$p/promotion.py"` from the repository root with the
same p as above. Add `--write` to regenerate [promotion.json](promotion.json)
and [promotion.bin](promotion.bin). The library and driver use the
first experiment's locked jemalloc dependency, PIC library bitcode,
edition 2024, optimization level 3, overflow checks, v0 symbols,
16 codegen units and driver ThinLTO. The probe is compiled only.
Offsets refer to unmodified ET_REL symbols. The two independent builds
must produce identical records and bodies. The matches require exact
FDE extent, identical exception bytes where present and equality
outside four-byte RELA fields with addend -4. The comparison checks
each field before reporting equality.

| Target FDE start | Role | Raw equal | Equal outside RELA | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x388cc70 | Promotion | 369/403 | 367/367 | 9 |
| 0x35617f0 | Bulk append | 2115/2215 | 2115/2115 | 25 |
| 0x4374530 | Insertion sort | 253/257 | 253/253 | 1 |
| 0x3700af0 | Large sort | 235/266 | 234/234 | 8 |

The promotion's 28-byte exception table agrees. Its GOT references
resolve to 0x6355830, 0x635de30 twice, 0x141e251 and the matched
large sort. The unwind call reaches the import through 0x63f0a50.
The three other direct edges reach 0x3daec70, the bulk append and the
insertion sort. The verifier changes each of nine symbols, truncates
each matched body, omits a field, changes a byte in each present
exception table and flips a bit at each non-relocation byte. All
changes are rejected. The existing four registry rows receive no
additional credit. The allocator bodies and deeper calls remain open.

The remaining vector conversion at 0x3daec70 is 623 bytes against
432 in the probe. Its second copy loop at 0x3daee10 handles four
rows per iteration. The probe advances by one 32-byte row.

## Vector conversion from the tracker build

The [ring row comparison](../RE-002-node115-alloc-ring-row-units/)
already registers this address with a stand-in row type. This replay
ties that code to an actual tracker call path and checks its frame.
In the validator set tracker, 0x368c0fe and 0x368c187 both reach
0x3cdf6b0. The same insert serves the finalized tracker above.
The call at 0x3cdf84c reaches 0x388cc70. The call at 0x388cc9c
then reaches the vector conversion 0x3daec70..0x3daeedf.

Run `CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 python3 -B "$p/vector.py"`.
Add `--write` to regenerate [vector.json](vector.json) and the
unchanged linked [vector.bin](vector.bin). The
[deposit entry build](../RE-010-i3917-bridge-deposit-entries/)
uses the locked tracker source. Two codegen units, ThinLTO and
retained link relocations reproduce this conversion in two clean
builds. The selector follows both insert calls in a368b9d0 through
the tree builder to the vector builder. The parents in this build
are used for selection only.

603 of 623 bytes agree raw. The only differences lie in five
four-byte RELA fields. The first four reference error, allocation,
and two deallocation calls through 0x64df498, 0x64df480 and
0x64df4a0. The last resolves via PLT to _Unwind_Resume. Scanning
623-byte FDEs yields one match outside those fields. The 16-byte
exception span at 0x30c0e8 agrees. The 68-byte FDE at 0x126aea0
and 32-byte CIE match except for resolved four-byte references
at FDE offsets 4, 8 and 17 and CIE offset 19. The replay rejects
623 byte flips, five missing fields, five target redirects, a
truncation and one mutation in each metadata record.

No registration changes. These independent builds resolve the
promotion calls across different compilation contexts. They leave
the full insert unmatched and do not prove one integrated layout.
Next isolate whether a different key representation changes which
half of the key the compiler addresses first at 0x3cdf927.

## Equal-length 0x3cdf6b0 experiment

Continue the locked insertion experiment above with one additional rustc
option, `-Cllvm-args=-pre-RA-sched=list-ilp`. The input Rust and dependency
versions are unchanged. This tests scheduling before register allocation.
It does not identify the original build flags. The comparison applies to
the same node #115 digest at the top of this packet. The new
[signer analysis](../RE-010-i3917-bridge-finalized-flow/keys.json)
also traces the call from 0x368ddba. This work follows the first
comparison in the same packet. Run from the root on Linux x86-64.

```sh
p=research/work-items/RE-010-i3917-bridge-voter-insert
python3 -B "$p/schedule.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3cdf6b0 --stop-address=0x3cdfa94 artifacts/node/115/hl-node
```

Two fresh builds produce the same [complete symbol](schedule.bin).
Use `--write` to regenerate it and the [raw comparison](schedule.json).
The first build context produced 1,002 bytes. This one produces 996.
Each side has 219 instructions. All 24 jumps agree in position,
opcode and destination. All eleven RELA offsets now agree, including
the six fields that previously needed a shift. Their symbols, slots
and constants pass the original binding checks. The 24-byte LSDA
agrees in full, including the cleanup edge from the range at +0x100
to +0x3c5. The new object has 759/996 bytes equal raw, 756/952
outside the eleven four-byte relocation fields. All 196 remaining
differences count against identity.

### Accounting for the differences

The records include both instruction sequences in each changed region.
Offsets below are relative to 0x3cdf6b0 or the compiler symbol start.
The checker compares exact instruction multisets in nine straight-line
regions and verifies that no jump enters their interiors.

| Half-open offsets | Observation |
| --- | --- |
| 0x42..0x52, 0x57..0x8f, 0x9b..0xb3 | Disjoint stores to the map or to the stack before conversion |
| 0xc8..0xd7, 0xd7..0xf5 | Loads to distinct registers before clearing three separate stack words |
| 0x11a..0x12d, 0x3c9..0x3dc | Four map stores, including the cleanup copy based at RCX |
| 0x178..0x18f | Two word stores and one vector store, with XMM0 cleared before use |
| 0x220..0x227 | INC R12 and ADD R13,32 exchange order. CMP AL,1 replaces their flags before the next jump |

In the two arms beginning at +0x277 and +0x297, the compiler exchanges
RAX and RSI relative to the node. The checker tests this substitution
separately before the join at +0x2a5, for the two joined reads and for
the eight stores. It also evaluates the three paths from +0x270, +0x273
and +0x297 using the original symbolic transfer. All key reads, resulting
stack words, preserved registers and the RCX test agree. The test replaces
the arithmetic flags used during construction. On either successor of
the jump at +0x2d6, both scratch registers are fully replaced before
any possible read. The ring branch still passes the index in RDX
through RSI before using RDX for the address of the key.

[Offline replay](schedule.log) rejects 68 instruction changes, a missing
or redirected operand at each of eleven fields, a truncation and a
changed exception table. These checks assume valid ordinary memory,
no concurrent observation of the temporary writes and no faults in
the reordered accesses. They do not model intermediate flag values,
instruction timing, the personality routine or full callee semantics.
The register substitution and reordering are diagnostic only. No
additional mask, twin credit, registry entry or gate change. Next
isolate the ordering of the two pointer additions in the compiler
before register allocation while retaining the original store order.
