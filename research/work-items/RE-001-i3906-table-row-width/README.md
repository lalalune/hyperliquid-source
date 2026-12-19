# How wide are the entries released after the hash table?

RE-001 / #3906 / foundation / rust-core. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Five call sites in three FDEs reach 0x4e4e470. The first cleanup
reads the bucket mask at +32 and the control pointer at +24.
The two panic locations in the binary identify hashbrown 0.15.2
src/raw/mod.rs at 2489:9 (mask plus one) and 169:43 (bucket count
plus group width). Both feed the same addition overflow handler.
The release subtracts the aligned bucket area from the control pointer.

The second cleanup uses the capacity and pointer at +0 and +8.
On normal exit the shift at +92 and LEA at +96 multiply capacity
by 32 and then by 3. The unwind path repeats this at +168 and +172.
Changing the row to 48 or 192 bytes changes just the shift counts at
95 and 171. All three release sites reach the same sized deallocator.

This is an independent Rust model for valid table allocations. An
exploratory build using IndexMap 2.7.1 directly produced 154 bytes
and omitted one overflow branch. The model retains both checked
additions and uses wrapping arithmetic for offsets that fit in a
valid allocation. Its panic records refer to probe.rs. The verifier
checks the original file, lines and columns separately. No claim of
identical source locations, concrete key/value types, invalid-state
behavior or first-party implementation is made.

Run from the root with Rust 1.95.0, x86_64-unknown-linux-gnu, Capstone
and the indexed artifact available.

    python3 research/work-items/RE-001-i3906-table-row-width/verify.py
    PYTHONPATH=tests python3 -m unittest test_table_row_width_115

One complete 192-byte FDE has 164 raw matches and 28 bytes in seven
compiler relocation fields. All 164 unmasked bytes match. Mutating
each byte separately breaks either the comparison or an edge check.
