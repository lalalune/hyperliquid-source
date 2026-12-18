# RE-001 · Two guarded exits for a 48-byte pair allocation

Foundation #3906, rust-core cleanup model. Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference checkout 3dc4885888942e34ec993a8b8a346b6c2c229f15.
All addresses are ELF virtual addresses.

## Evidence

Do both copies release the same pair size and select comparable tree
layouts? At 0x2306500 and 0x594fb00 NEG sets overflow only for 2^63
and carry for every nonzero input. Bytes 70 03 72 0a c3 at +10 send
the overflow case to +15, ordinary nonzero words to +24 and zero to RET.
The tree branch advances the address by 24. The vector branch shifts
left four and multiplies by three before releasing storage.

The [Rust probe](probe.rs) models a tag at +16 overlapping the vector
capacity, then a union at +24. A four-byte key and forty-byte value
occupy 48 bytes as a pair. The model assumes the active field is valid,
elements need no drop and storage is consumed only once. Exact source
types and ownership remain open.

The two PLT32 fields at +20 lead to 0x2470ac0 and 0x52431f0. Both
845-byte targets equal the placed bodies in the [prior link packet](../RE-002-node115-hashbrown-residual-containers-link/README.md).
Their 496 and 592 byte node sizes agree. The [records](records.json)
include six references per tree, with distinct source location addresses.
The local tree probe differs in 18 non-field bytes per child. Neither
child receives new credit. The GOTPCREL fields at +40 both reach
0x64df4a0 then 0x635de30 via RELATIVE, consistent with _rjem_sdallocx.
All outer fields have width four and addend -4. Only the two 44-byte
FDEs enter the registry, with 74/88 raw and 72/72 non-field matches.
Single-bit mutations at each byte fail comparison or edge checks.

The [104-byte pair lead](../RE-015-i3921-borrow-user-deque-drops-115/README.md)
at 0x29eb2c0 produces a 40-byte control. At +10 its target has JNO
71 09 while the local model emits JO 70 03. The [replay](offline.log)
retains both bodies. Next investigate the block order for this excluded
case and the instruction sequence at +67 in the tree probes.

## Reproduction

With Rust 1.95.0 targeting x86_64-unknown-linux-gnu, Capstone 5.0.7
and the pinned node and FDE index, run from repository root

    python3 research/work-items/RE-001-i3906-map-pair-48/verify.py
    PYTHONPATH=tests python3 -m unittest test_map_pair_48_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The verifier rebuilds the manifest-pinned source with O3, ThinLTO,
one codegen unit and overflow checks. Static comparison only.
