# RE-001 #3906 · Sequence arm of the empty-voter map

Foundation, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference a0572ffb6c. Can a sequence visitor with a 12-byte
row and an uninhabited key reproduce the inline collection path?

## Evidence

The complete .eh_frame FDE is [0x3769bb0, 0x3769dad) in ELF VAs.
The ValueState reader at 0x40b2660 references the two-element
description at 0x7c5f20. Two sites lead to 0x3ca7450, which calls
this visitor at 0x3ca7541 and map visitor 0x3755170 at 0x3ca7682.
Both paths reach 0x430a870 and 0x456af10. The sequence path uses
0x3f5fe30 to read a pair. Its call to 0x430a870 is at 0x3f5ff4d.

Growth through 0x64e69a8 reaches 0x43bd2b0, which loads 12 at +0x2c.
The length check at +0x101 selects the sort path for two or more
rows. The indirect sort call through 0x64e69b0 reaches 0x36fac10,
then control returns directly to 0x3769cbb. The shrink call targets
0x456af10. The duplicate-key path begins at 0x3769d35. The presence
of these branches alone establishes no reachable nonempty input.

## Implementation and comparison

The MIT probe adapts the RE-008-alt-oracle-hip3-template map with an
explicit loop over adjacent rows. It uses a zero-variant enum and a
chrono NaiveDateTime wrapper. These model choices follow the map arm
in RE-001-node115-foundation-json-no-voter and the parent reader in
RE-001-node115-foundation-p07-json-state-readers. Nominal types remain
inferred. Cargo inputs follow the withdrawal queue probe for a controlled
comparison. This probe uses the local map implementation in src/lib.rs.

The exploratory build using Iterator::any yielded 513 bytes with an
additional call and ud2 after sorting. Checking for length change after
dedup_by produced 503 bytes. The explicit loop reproduces the 509-byte
extent. This is a compiler result for this instance. Other key types
and the full collection implementation are outside scope.

Two clean builds agree on the records and body. One relocation-qualified
visitor, zero raw-equal bodies. 476/509 bytes agree raw and 473/473
outside nine four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
The census retains names, offsets, targets, hashes and unwind records.
The shared comparator checks CIE, FDE and LSDA, accounting separately
for the personality, CIE reference, initial PC and LSDA pointer. Replay
checks error, end, growth, sort and duplicate branches. Shifted starts
and changed opcodes fail. An alternate pair reader and shrink helper
pass masking but fail binding, as does each changed displacement.

## Limitations

The shrink and custom error bodies qualify separately. Probe/target
lengths differ for growth (88/100), pair reader (537/583) and sort
(272/264). No credit for helpers or the prior map visitor. No recursive
closure, data, vtable or linked ELF claim. No gate change. Next compare
the enum error path inside the pair reader with the map arm.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
Capstone 5, pyelftools and GNU c++filt. Use fresh outputs at repository
root. Cargo.lock and build.sh select offline ThinLTO release builds,
overflow checks, v0 symbols and 16 codegen units. Static analysis only.
No candidate or captured program runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-no-voter-time
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/nv25-$i"; done
python3 -B "$p/replay.py" work/nv25-1 work/nv25-2 >work/nv25-replay.log
cmp "$p/offline.log" work/nv25-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses census.py
with --register followed by make catalogue.
