# RE-008 #3928 staking validator profile entry

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At b492e37dbe5b1d1859eaae474e52c64144c0f5f2 the epoch replay substituted
AL=0 for every append. Independent MIT Rust profiles::locate in
src/node115-staking-projection now distinguishes duplicates, vacant leaf
positions and the empty root. No dependency or Cargo.lock changes.

## Reproduce

From root with versions in offline.log. replay.py builds the component and
probe with rustc --edition=2021 -O and --extern. Only new Rust runs natively.

    d=research/work-items/RE-001-node115-staking-reduction/i3928-profile-entry
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
    cargo test --offline --locked --manifest-path src/node115-staking-projection/Cargo.toml
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: base verify and catalogue-check passed. 12 focused tests passed with changes.
Proof of change: 897 matching outcomes including 250 duplicates and one null root.
Runtime logs: [full FDE bytes, caller branches, relocation, results and controls](offline.log).

ELF VAs. At 0x36c7ee4 the projection passes the accumulator and 48-byte
row. AL nonzero branches to 0x36c7f35 with the exported assertion string.
0x3901070..0x39011f7 compares unsigned qword then two memcmp spans at
+8 and +28. Equality at any depth returns one. Otherwise the first larger
key or count at +0x21a selects the +0x220 child array slot until height
borrows. The helper passes header address, entire row, leaf, zero and
slot to 0x3710230 and returns zero. The last slot word is ignored for
null root as confirmed by the branch at 0x3710244.

## Implementation and comparison

Static interpreter with memcmp modeled by first unsigned byte difference
and insertion call replaced by argument observation. Check actual AL,
unchanged arena and all meaningful argument words. Synthetic nodes cover
0..11 separators, leaf and internal equality, extreme totals, each byte of
both spans and opposing later differences. Sparse trees exercise routing
without asserting writer reachability. Rust rejects truncated, null child
and oversized views locally. Mutating AL, continuation comparison and
second span offset changes results. An earlier control at 0x39010aa changed
an opcode and halted outside mapped memory, excluded from semantic controls.

## Results and limitations

No byte comparison, masks, two-build claim, gate or registration. Sorted
valid native trees assumed. Allocation, unwind, split and insertion writes
remain separate. Next trace 0x3710230 and its non-full leaf descendant.
