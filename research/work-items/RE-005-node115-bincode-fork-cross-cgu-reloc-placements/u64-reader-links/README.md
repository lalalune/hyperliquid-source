# RE-005 #3907 · Which u64 reader calls can LLD reproduce together?

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision d4dd492371084f1aa5bedb0acb67b9c0c86e6868.
Static comparison only. The only executable test is independent Rust.

## Evidence

Parent rebuild.py placed individual fields. Here LLD places them from
an unmodified rustc object. With the parent's mixed caller the first
GOT cell points at rejection and the second at slow decode, reversing
the observed order. Instantiating only the u64 reader in scalar.rs
reproduces the order and all three fast calls. This is a sufficient
compilation context. The original codegen partition remains unknown.

Parsed .eh_frame extents in ELF VA coordinates, exclusive ends.
Counts cover whole bodies with zero masks. No binary editing.

| VA | object equal | pair equal | slow alone with helper |
| --- | ---: | ---: | ---: |
| 0x2cd7ac0..0x2cd7ba5 | 213/229 | 229/229 | omitted |
| 0x58225c0..0x58226fc | 306/316 | 312/316 | 316/316 |
| 0x5822700..0x582270e | 14/14 | 14/14 | 14/14 |

Pair total 555/559, two exact functions and one unequal. Both 16-byte
relative branch tables at 0x60be8c and 0x935c24 match. The call at
0x2cd7b6a uses 0x64e6c38 → 0x58225c0. Calls at 0x2cd7b82 and
0x2cd7b9a use 0x64e6c40 → 0x5822700. Each GOT cell and RELATIVE
record agrees. Moving the GOT eight bytes changes fast offsets
172, 196 and 220. The pair also uses 0x64e6c40 at 0x58226d9 and
0x58226f1 where #115 uses 0x64e7f78 with the same destination.
Only slow offsets 283, 284, 307 and 308 differ. Dropping the fast
root and placing the GOT at 0x64e7f78 yields 330/330 bytes including
the helper and matches that cell and RELATIVE record separately.

The fast reader compares remaining length to eight. On markers 254/255
the fast calls load ESI=2 and EDX=4/12. The slow calls load ESI=3 and
EDX=4/12 after consuming the tag. The shared helper stores 3, SIL and
DL in successive bytes. Thus the harness reports expected U32 with
nine bytes available and U64 on a shorter input. markers.rs checks
all 256 leads at lengths 1 through 10, including cursor, eight-byte
charge, error fields, missing payload length and little-endian values.
This exercises the reconstructed Rust only. See offline.log for complete
target bytes, differences, call context, tool versions and build hashes.

## Reproduce

From repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 and bundled LLD 22.1.2 on x86_64-unknown-linux-gnu

    d=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/u64-reader-links
    python3 -B "$d/replay.py" >work/3907u64.log
    cmp "$d/offline.log" work/3907u64.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Uses ../upper-reader-link/compare.py and the parent MIT harness fork.
Direct rustc edition 2021, opt-level 3, overflow checks, v0 symbols
for comparison, no Cargo dependencies. Both builds agree for the
object and each PIE. reader.ld supplies section VAs. Neither PIE runs.
No unwind reproduction, new window, gate or whole-image claim.
Next resolve the intervening GOT entries from real referenced symbols
to test both rejection slots in one link.
