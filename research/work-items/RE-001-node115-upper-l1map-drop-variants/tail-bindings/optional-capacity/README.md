# RE-001 · Optional byte buffer release and two 48-byte descriptors

Foundation #3906, rust-alloc. Linux x86-64 hl-node 115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Why a 27-byte drop appears twice

The [variant inventory](../../../RE-009-node115-vtg-p-variants/README.md)
leaves the value descriptor 0x64778b8 and field descriptor 0x6494050
unclassified for variant 0x59. Both have size 48, alignment 8 and the
same two method addresses 0x46716c0 and 0x4671660. Their first words
resolve to different drops, 0x3d13630 and 0x46eeae0 respectively.

The first method builds five field and descriptor pairs. The verifier
follows their stack stores in visit order and reads the child layouts
from .data.rel.ro using the ELF section mapping and RELATIVE entries.

| Offset | Descriptor | Size | Alignment |
| ---: | --- | ---: | ---: |
| 42 | 0x6491508 | 1 | 1 |
| 0 | 0x6491530 | 16 | 8 |
| 16 | 0x648f7e8 | 24 | 8 |
| 40 | 0x648f630 | 1 | 1 |
| 41 | 0x648f630 | 1 | 1 |

At offset 16, the child's visitor 0x4514670 subtracts the first word
from zero for flags and branches on no overflow. Only the signed minimum
takes the overflow path. The two parent drops load that same word into
RSI. NEG on a copy sets OF for the minimum and clears CF for zero.
JO and JAE both skip to the return. Otherwise the pointer at offset 24
and the unchanged byte capacity go to sized deallocation. This explains
why an empty owned buffer and the absent variant both skip the release.
The child drop 0x46ea240 and both methods receive no new coverage.

A third complete FDE at 0x51c44d0 first drops two ordinary buffers at
offsets 32 and 56. The same optional guard appears at offset 80.
Three direct E8 sites pass stack addresses at rsp+528, rsp+496 and
rsp+512. There is no evidence here that this third owner is a variant
0x59 value. The scan starts decoding at indexed FDE boundaries and
does not enumerate indirect calls.

## Compiler controls and limits

The [probe](probe.rs) uses the sibling sized allocator and independently
models the observed field offsets. At rustc 1.95.0 ThinLTO level 2,
Option<Vec<u8>> and Option<String> produce the same complete sections
and relocation records. Plain Vec<u8> uses JE. At level 3 the optional
probe uses JLE. Both shorter controls lose five bytes per function.
The optimization comparison concerns these builds only. The original
compiler flags, nominal types, string validity and variant semantics
remain unresolved.

Only two default compiler sections are stored, 102 bytes in total.
Across three FDEs 109 of 129 positions agree raw, including every
non-field position. Zero raw-equal functions, three relocation-qualified
only and zero unmatched in this selection. Five four-byte GOTPCREL
fields retain zero placeholders for _rjem_sdallocx with addend -4.
The linked instructions independently reach 0x64df4a0 with RELATIVE
addend 0x635de30. Each single-field mutation survives masking and fails
the slot check. All eight skip mutations break qualification. No
placement, first-party identity or gate credit is claimed.

## Offline replay

From the repository root with the indexed ELF, Capstone 5.0.7 and the
rustc 1.95.0 x86_64-unknown-linux-gnu standard library installed, run

```sh
p=$h
python3 "\$p/verify.py" > /tmp/optional-capacity-115.log
cmp "\$p/offline.log" /tmp/optional-capacity-115.log
python3 -m unittest discover -s tests -p test_foundation_optional_capacity_115.py
python3 tools/byte_window_overlaps.py
```

The verifier checks committed bytes and hashes by default. Use --emit
to regenerate the archive, records, shard and index. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-8): verify.py now tags windows whose compiled symbol is core::ptr::drop_in_place glue rust-core (registry rule, RE-002-node115-alloc-owner-corrections-4) instead of rust-alloc. verify.py --emit was rerun: only the shard tags changed; records, bodies and offline.log are byte-identical.
