# RE-001 #3906 Foundation raw literal split

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 222005b74705fb0168d685e548a49d5494a5edfb stopped at scan slices.
Independent src/node115-three-digit-decimal/lib.rs
ba9bb760cdaae8b75d7108222650c138af3acf2b12fc4b944a0abeeade5fd868
now projects the mutable tail and frozen output. Lock unchanged.

## Reproduce

Run from repository root on Linux x86-64. Versions and linked VA bytes
are in raw.txt. Only local Rust is executed.

    p=research/work-items/RE-001-node115-three-digit-decimal/raw-split
    bash "$p/replay.sh" >work/split.log && diff -u "$p/raw.txt" work/split.log
    cargo test --offline --locked --release --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence and comparison

Both calls at 177bd80 and 177bdb9 enter 177b440. For zero descriptor
word, after advancing by +32 prefix length, +40 payload length feeds
177b570. The indirect edge at 177b592 resolves via 64e08e8 to 161d6b0.
Full FDEs for those three functions and 161d5f0 are retained.
161d6dc increments the even owner's count at +32. Odd input takes
161d6f1 with count two, replacing the owner with an allocated aligned
pointer whose five words are written at 161d63c..161d64b. Thus on
normal return both descriptors have even owner. The tail loses the
whole cut from length and capacity. Both head sizes become the cut.
177b598 resets the cursor even for zero cut. Only the head loses
the skipped prefix again, yielding payload length. The even branch
of 177e700 copies data, length, owner with table from 64e07d8.
No claim for the rest of that FDE.

check.rs compares a staged head/tail oracle using extracted constants
with the direct Rust projection. Synthetic tokens include wrapping
arithmetic cases outside real allocations. 85140/85140 cases and
4/4 count/carry checks passed. Three constant mutations failed as
expected. Four crate tests passed. No pointer access, allocation,
atomic ordering, error side effects, unwind, or compiled equivalence
claimed. No masks, registration or gate requested. Next connect
the two raw splits to the scan and test retained trailing input.
