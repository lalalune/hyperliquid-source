# RE-001 · Resolve the 104-byte pair branch order

Foundation #3906, rust-core cleanup model. Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference revision 1960058ee179b7f9abe4d1b0e3dfa6a894def206.
All addresses are ELF virtual addresses.

The [48-byte pair analysis](../RE-001-i3906-map-pair-48/README.md) excluded
0x29eb2c0 because its 40-byte control began the branch sequence with JO.
Can a Rust build reproduce both exit positions here?

## Evidence

At 0x2a3cdf4 a direct call passes RSP+16. The callee negates a copy of
the word at +16 in that object. JNO 71 09 at instruction offset +10
skips the tree exit unless the word equals 2^63. JAE 73 10 at +21 then
returns for zero. Otherwise IMUL 48 6b f0 68 at +27 scales the original
word by 104. The model uses an eight-byte key and 96-byte value.

With a cold zero case and ordinary O3 placement, JO 70 12 sends the
overflow path to the end. ExtTSP placement without profile data moves
it immediately after the guard. [Replay](offline.log) shows the baseline
and [records](records.json) retain both relocation layouts. These
options were selected after observing the mismatch. They cannot prove
the original compiler settings or the actual type.

The sole new FDE has 32/40 raw and 32/32 non-field matches. PLT32 at
+17 reaches 0x2476be0. GOTPCREL at +35 reaches 0x64df4a0 then 0x635de30
via RELATIVE. Both fields have width four and addend -4. A one-bit
change at every position separately fails comparison or destination checks.

The [prior tree evidence](../RE-002-node115-sysroot-imports-link/README.md)
replays over 849 bytes with its own field at +835. We check four
allocator references, the location reference, failure slot and 1160
and 1256 byte node sizes. The local ExtTSP tree body has 883 bytes.
No new child credit. Next compare the tree layout across placement modes.

## Reproduction

From repository root with pinned node and FDE index, Capstone 5.0.7
and Rust 1.95.0 targeting x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-001-i3906-wide-tree-guard/verify.py
    PYTHONPATH=tests python3 -m unittest test_wide_tree_guard_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The verifier builds the manifest-pinned source twice with ThinLTO,
O3, overflow checks and one codegen unit. The model assumes valid
active union storage, trivially droppable pairs and one-time consumption.
Static comparison only. Neither probe nor captured code is executed.
