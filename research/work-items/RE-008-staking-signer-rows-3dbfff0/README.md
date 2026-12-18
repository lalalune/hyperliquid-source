# RE-008 #3928 · Snapshot owners projected to signers

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0420e8eabf. Staking. Static ELF analysis only. This packet connects
the snapshot-signer-votes findings to batch 25's 80-byte map caller with
a real consuming iterator. The new window contains the inlined staking
projection and both profile lookups, including the missing-profile path.

## Observations

ELF VAs, ends exclusive, .text file offset VA minus 0x1000. In
[0x4224b30,0x42258c8) the call at 0x42254aa reaches the map constructor
[0x3bcb9a0,0x3bcbb02). At 0x3bcb9e0 it calls
[0x3dbfff0,0x3dc0732), FDE 0x126c9d0, LSDA 0x30d1cc. Both first-row
and remaining-row loops are in this collector.

- The input discriminant 2 selects ring consumption. Capacity, buffer,
  head and length sit at +8, +16, +24 and +32. The tree path calls
  0x3905690, reading addresses at node +0x60 plus 20 times index and
  weights at +8 plus eight times index.
- At 0x3dc00a2 the iterator's +72 pointer supplies the profile context.
  +0xd0 selects the profile map. Its ring rows have stride 112, value
  offset 24. The tree steps by 88 bytes. At 0x3dc0262 and 0x3dc05cf
  the lookup chooses between the original address and the 20-byte
  signer at profile +60. The weight survives the projection.
- The caller sorts by address and calls 0x3d99000 at 0x3bcba08.
  The swaps on equal keys keep the last projected row, including when
  a fallback address collides with another owner's signer. The authored
  boundary harness checks this on both representations. It gives no
  independent proof of the target's long-sort stability.

## Build and evidence

bridge.rs and probe.rs adapt the repository's MIT identity batch 25 and
reward row probe. Layout stand-ins constrain observed offsets only. The
profile getter returns a reference and the projection borrows its fallback.
An upstream sorting method keeps driftsort_main shared through the GOT.
These are sufficient build choices. Original crate graph, names, remaining
fields and flags are unknown. Rust sysroot code retains its licenses.

The verifier uses the sibling reward-rows packet's object reader, placement
and data checks with a separate signer call plan. All direct destinations
follow compiler-emitted symbols. Dynamic imports and relative slots are
checked against the ELF. PLT32, PC32 and GOTPCREL use S+A-P with A=-4.
The 20 collector fields consist of four dying_next calls, two memcmp
slots, two profile searches, three frees, one handle_error, one allocation,
one reserve, two drop calls, two resume calls and two panic-in-cleanup slots.
Every other byte must agree. Placed bytes are comparison output only.

Ten of 13 distinct FDEs match, 6,584 bytes. One is raw-identical
(0x3d99000), nine match after placement. **Only 0x3dbfff0 is added**,
1,781 raw equal bytes and 1,858 after placement. Its CFI instructions
and all 80 LSDA bytes agree. Unwind addresses are resolved separately.
Only the insertion sort has four extra source CFI padding bytes. The
collector is unique in the same-size FDE scan outside its 20 fields.
Caller, dedup, ring search, reserve, drop glue, tree builder, repack,
insertion sort and bulk push already have comparisons and receive no
new credit. The two source insertion sorts point to one target copy.
census.json records raw sections, symbols, placed bytes, unwind data,
assertion bytes and source locations, checksums and negative builds.

The tree step 0x3905690 has 769 non-field differences at equal size 938.
Ring shrink 0x4563680 measures 357 versus 334, finish_grow 0x43bd550
349 versus 233. These remain open in this build, along with external
driftsort code, allocation, unwind services, vtables, other helpers and
whole-ELF identity. No gate change. Next compare the tree step's initial
branch ordering while retaining both collector loops.

## Reproduce

From repository root, Python 3.12.3, pyelftools 0.33, rustc 1.95.0
(59807616e). Two fresh builds use an edition-2024 rlib and a ThinLTO
cdylib, PIC, opt-level 3, overflow checks, 16 downstream units, import
limit 100 and two LLVM threads. Exact argv in census.json. The linker is
disabled for object comparison. A separate system-allocator binary runs
the authored tests on both ring and tree inputs and profiles, missing
keys, collisions, maximum and zero weight, 19/20/21 and 63/64/65 rows.
No node code runs. Use --write to regenerate the JSON and binary.

```sh
p=research/work-items/RE-008-staking-signer-rows-3dbfff0
python3 -B "$p/census.py" >work/signer-rows.log
cmp "$p/offline.log" work/signer-rows.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3dbfff0 --stop-address=0x3dc0732 artifacts/node/115/hl-node
make verify catalogue-check
```

offline.log records 128 cases and each complete comparison. Inlining
the getter explicitly produces 1,890 bytes, copying the fallback by
value produces 1,941. Keeping the first duplicate leaves collector
bytes unchanged but breaks the 312-byte dedup match. All byte mutations,
one-byte destination shifts and shortened or extended candidates must fail.
