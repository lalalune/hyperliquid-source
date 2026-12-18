# RE-001 · Which size words bypass release at 0x230aed0?

Foundation #3906, rust-core cleanup model. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference checkout af2f3f58c4ee186d19ea6955964a594a557280db. Addresses are ELF VAs.
The [inventory](../RE-011-i3922-evm-rpc-owned-inventory/inventory.tsv) supplies
a lead. Only the complete FDE [0x230aed0, 0x230af02) receives a comparison.

## Evidence

Let H be 2^63. Adding H-1 modulo 2^64 and branching below 2 at +17
(72 0d) excludes exactly H+1 and H+2. LEA doubles the original size, so
the test and 75 01 at +30 fall through to RET only for 0 and H. On the
other path the operand swap at +33 passes the pointer first and the
**original** size second. EDX is cleared. The indirect jump at +44
(ff 25 9e 45 1d 04) uses slot 0x64df4a0, whose RELATIVE entry gives
0x635de30. The source object names _rjem_sdallocx.

[Offline output](offline.log) lists 22 decoded direct calls and the two
argument registers prepared nearby. For example, 0x23035f7 uses adjacent
words at RBX+56 and RBX+64. A tagged optional allocation fits this pattern.
Field ownership and the original type remain unknown. Trace constructors
writing these two words next to distinguish possible tag assignments.

## Reproduction

From repository root with the pinned artifact and FDE index, Capstone
5.0.7 and Rust 1.95.0 for x86_64-unknown-linux-gnu installed, run

    python3 research/work-items/RE-001-i3906-guarded-release/verify.py
    PYTHONPATH=tests python3 -m unittest test_guarded_release_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The manifest pins the local Rust reconstruction. verify.py rebuilds all
three variants without executing the target. Default O3 gives 38 bytes.
Selecting sroa,instcombine,tailcallelim without prepopulated passes gives
50 bytes with 13 differences at +17..23 and +27..32. Disabling block
placement puts RET at +32. These options and the guard model were chosen
after inspecting the target. They cannot identify the original build.

[Records](records.json) preserve 46/50 raw and 46/46 non-field matches.
The only field is the object's GOTPCREL displacement at +46, width 4,
addend -4. Flipping one bit in each byte separately breaks the comparison
or the slot check. No caller credit, raw equality or acceptance gate change.
