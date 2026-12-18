# Which row fields survive a change of vector position?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Compare 0x300ab00 with 0x3011f60 and 0x3014130 with 0x301dbf0.
The vector capacity moves from +8 to +24 or +32 respectively. The
328-byte and 352-byte rows still pass row+16 to 0x3d8e910 and
0x3d85960 respectively in both the ordinary and exceptional loops.
The other eight bodies pass the row base. Tag 9 selects the vector.
The first two table entries route the address at result+8 to
0x3025e80. This distinguishes the family from by-value error drops.

The replay checks 36 stack arguments, 84 signed table entries,
the exception call-site bytes and all 96 relocation targets in 12
complete FDEs. Raw agreement is 2909/3254 and agreement outside
those fields is 2870/2870. See offline.log for each start, stride,
prefix selector (zero for plain vectors), child, LSDA and table offsets.
Only the function bodies count. Child types, original Rust names and
runtime reachability remain unresolved. Static analysis only.

From the repository root with Rust 1.95.0, x86_64-unknown-linux-gnu
and Capstone 5.0.7, run

    python3 research/work-items/RE-001-i3906-rmp-row-projections/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_row_projections_115
