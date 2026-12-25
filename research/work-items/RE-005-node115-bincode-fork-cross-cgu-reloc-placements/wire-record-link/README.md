# RE-005 #3907 · Do both address records reach the same nested wire readers?

Serialization on Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision f7d3e1490cac06f66e89db709f02215d164a80e8.
Static comparison and synthetic Rust tests only. No cryptographic operations.

## Evidence

The [record comparison](../../RE-005-node115-serialization-addr20-signature-decode/README.md)
used a stand-in with four sequential reads. That misses the up-front
32-byte claim. Here both callers share a real Rust reader for the two
groups and final byte. All eleven direct calls match in a single PIE.
The table gives ELF virtual starts and complete parsed FDE lengths.

| Inferred role | Start | Equal bytes | Direct destinations |
| --- | --- | --- | --- |
| Plain record | 0x29357b0 | 428/428 | address, fields |
| Record with extra u64 | 0x2935960 | 375/375 | address, fast, fields |
| Fields | 0x2cd7830 | 291/291 | words twice |
| Address | 0x2cd7d20 | 102/102 | none |
| Words | 0x2cd7d90 | 536/540 | fast four times |
| Fast | 0x2cd7ac0 | 229/229 | none |
| Slow | 0x58225c0 | 312/316 | none |
| Rejection | 0x5822700 | 14/14 | none |

## Implementation and comparison

wire.rs adapts the MIT record types and conversions from the linked
record packet, the safe collector and refund schedule from
[limbs.rs](../../RE-008-node115-consensus-signature-limbs/limbs.rs)
and the parent MIT fork byte reader with inline enabled. The group
reader is private and concrete. A generic trial emitted 543 bytes.
A separate non-inlined byte reader left a 262-byte fields body.

As in adjacent address-reader-link, LLD selects PIC scalar definitions
before the PIE caller definitions with the same Rust crate name.
wire.ld specifies positions. Rustc emits Location records at the two
panic sites. Their placement matches, but both records differ in path
pointer, length and line, and the unwrap column differs. The two
panic calls use dynamic Rust libstd imports at 0x64e6c48 and 0x64e6c50
instead of RELATIVE slots 0x64df830 and 0x64df848. Slow rejection calls
use 0x64e6c40 instead of 0x64e7f78 with the same destination. This leaves
four of seven indirect calls unequal. Both branch tables and the two
fast GOT cells including RELATIVE records agree. Raw zero GOT bytes
alone do not establish agreement. No masks or patched instructions.

Two builds agree. Object text matches 2218/2295 bytes and linked text
2287/2295. offline.log includes full bytes, unequal offsets, relocation
records, versions, hashes and four changed-displacement controls.

cuts.rs checks 30 lengths by 86 limits and 31 lengths by 94 limits
(5,494 cases) with distinct literal words and final byte 255. The
[record traces](../../RE-005-i3907-record-decoder-emulation/README.md)
and limb comparison ground the expected stages. At limit 51 the plain
record charges 52 and fails immediately after the address. The first
group refunds eight before each scalar charge. A short group therefore
retains the entire claim. Tests check suffix, charge, error and payload.
Only the independent Rust test executable runs.

## Reproduce

From repository root with work/ present on x86_64-unknown-linux-gnu,
Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 with bundled libstd and LLD
22.1.2, GNU readelf. Direct rustc edition 2021, opt-level 3, overflow
checks and v0 symbols for comparison. No Cargo dependencies.

    d=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/wire-record-link
    python3 -B "$d/compare_wire.py" >work/wire.log
    cmp "$d/offline.log" work/wire.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

No new windows or gate requested. Layout inputs, source names, original
CGUs, unwind reproduction and full ELF identity remain open. Next check
whether the fork's separate decoder and array source modules reproduce
the two panic records and their path relocations together.
