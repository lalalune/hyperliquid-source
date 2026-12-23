# RE-008 #3928 · CStaking MessagePack tracker and cleanup

Staking on Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 435cc5d468. All addresses are ELF virtual addresses with
exclusive ends. Does the sequence path reach the same tracker as the
jvt map arm? Which of the reader's cleanup calls have a consistent
compiled graph in the [JSON drop experiment](../RE-008-staking-cstaking-drop-tree/)?

## Evidence

The direct calls at 0x185216e and 0x18bc293 both select 0x19123b0.
Its map call at 0x19124ed selects 0x182ac30. Index 9 in the table
at 0x4abcb4 selects 0x182b325. The [earlier dispatch comparison](../RE-008-staking-cstaking-map/)
binds the duplicate diagnostic to jvt. After the guard at 0x182b335
the E8 at 0x182b349 calls 0x1aa4410. The sequence path in 0x19123b0
uses 0x191330b to reach 0x18bb790, which calls the very same
0x1aa4410 at 0x18bb7ba. The copied-byte visitor is a separate branch
at 0x19129fe.

| Function | FDE record | LSDA | Raw equal | Text | Fields |
|---|---|---|---:|---:|---:|
| 0x19123b0..0x1914762 | 0x1095d58 | 0x1ac5d8 | 8509 | 9138 | 163 |
| 0x1830030..0x1831868 | 0x108779c | 0x1a43b8 | 5729 | 6200 | 133 |
| 0x18bb790..0x18bb820 | 0xce02c4 | none | 141 | 144 | 1 |
| 0x1aa4410..0x1aa5b70 | 0x109d0fc | 0x1b5790 | 5644 | 5984 | 89 |

The sequence helper tests the 32-bit remaining count at +8.
Zero skips the read and writes the high-bit-only sentinel.
Otherwise it decrements the count and passes zero in edx to the
reader. A returned first word equal to that sentinel selects the
error copy and increments the outer tag. The value path copies 56
bytes. The inner reader references name, hsc and i twice each.
Its 16-byte descriptor at 0x641f8d0 uses the 42-byte diagnostic at
0x5cd069. All three object references at +0x3b1, +0x9d1 and +0xf74
must agree. This supports the RawSignatureTracker interpretation
for this path. Generic policy and address types remain inferred.

## Implementation and comparison

build.sh stages the MIT [state harness](../RE-008-alt-state-type-decoders/)
and its lockfile. It retains the Hash32 proposal rows, validator and
signer set iteration, Round history and the existing Rust offset probe.
The wrapper control produces 173 bytes at 0x18bb790. Making VoteTracker
an alias gives 144, but the diagnostic uses VoteTrackerInner (39 bytes).
The named build uses the observed Rust identifier RawSignatureTracker.
It preserves the four compiled text bodies and fixes the descriptor.
The three source prefix mappings are explicit. Before mapping the
rmp-serde prefix the Location at 0x641f9b0 had path length 76 versus 61.

Both fresh builds reproduce 20,023 of 21,466 bytes raw, all 19,922
outside the 386 four-byte fields and all 21,466 after placement.
Zero raw-equal, four relocation-qualified, zero unmatched in this group.
records.json includes the unlinked text, field offsets, symbols,
kinds, addends, destinations, hashes, CFI and exception tables.
PC32, PLT32 and GOTPCREL use symbol or slot plus addend minus field VA.
Operand destinations come from the target and are checked for consistent
symbol use. Table references use -4, 896 and 968. Other fields use -4.
Each table cell is itself a PC32 relocation to a code label.
The 225 and 18 cells at 0x4d08bc and the 225, 18 and five at
0x54aac8 reproduce 1,964 data bytes. Every label lands on an instruction.
The comparison also checks six Locations, the duration constants,
the Expected vtable and method, the Display thunk and GOT references.
Shifted starts, truncations, endpoint changes, changes to placed
fields and the first and last cells of each table reject. A field
change survives masking alone.

## Cleanup comparison and limits

Of 86 distinct direct Rust call targets excluding _Unwind_Resume,
80 match outside their own fields. That count includes the three
children above. The six failures are preserved in offline.log.
The calls at 0x191263c, 0x19143ee, 0x19145c1 and 0x1914728 select
0x18a2700. Its reader-build candidate is 1214 bytes against 1236.

cleanup.py independently rebuilds and checks the earlier JSON
experiment's results, then starts a second placement of its Rust
destructor symbols at 0x18a2700. The verifier follows every PLT32
edge and checks all repeated symbol bindings, allocator calls, CIEs,
FDEs and LSDAs. It uses the original packet's compiler text and
relocations after verifying them against both new builds. The
two Result and JSON error functions outside this traversal are excluded.
Of 75 FDEs (28,439 bytes), 59 have the same address in both walks.
The 16 distinct MessagePack placements have 3,576 bytes, 3,124 raw
equal and 128 fields. Substituting the corresponding linked JSON
bodies passes their masks and fails raw comparison for all 16.
The 82 symbol names give 75 addresses, counted once per address.

Twenty direct reader destinations overlap the cleanup traversal.
Fifteen have the same unplaced text. Five have mismatching reader
candidates but agree in the separate cleanup build. These include
the iterator at 0x2447f90 and PendingWithdrawals at 0x18a6cb0.
The map visitor at 0x182ac30 still has 20,792 compiled bytes against
21,490. No joint link across builds, ownership change, registry
credit, whole-ELF result, execution or gate change. The direct helper
checks do not place their entire descendant graphs. Next isolate
the pending-withdrawal iterator and tree drops in the reader build.

## Reproduce

From repository root on Linux x86-64 with Cargo and rustc 1.95.0,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Builds are locked and
offline, with ThinLTO, overflow checks, 11 library units, import limit
95, saved objects and no final executable. Use fresh work names.
The Wei build uses one Cargo job here. No program under test runs.

~~~sh
p=research/work-items/RE-008-staking-rmp-tracker
for n in a b; do
    bash "$p/build.sh" "rmp115-$n"
    sed 's/"-j2 "/"-j1 "/g' research/work-items/RE-008-staking-wei-reader/build.sh | bash -s -- "tree115-$n"
done
bash "$p/build.sh" rmp115-c wrapper
bash "$p/build.sh" rmp115-d alias
python3 -B "$p/verify.py" work/json5/{rmp115-a,rmp115-b,tree115-a,tree115-b,rmp115-c,rmp115-d} >work/rmp115.log
cmp work/rmp115.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x18bb790 --stop-address=0x18bb820 artifacts/node/115/hl-node
~~~

Use --write to regenerate records.json. The named library source
SHA-256 is d32e9dee87a895870ac0e909186380d037cc53faaf0ba184a18d09bca3a644b7.
