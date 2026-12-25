# RE-012 #3911 TCP compressor unwind records

Transport dependency, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and source base `2fbe341173b161355d9992ac3e058aefd1ae8ff1`.
Static comparison only. No captured executable or probe execution.

## Evidence

Change types: non-ui

Proof of change: [compressor placement](../compressor-placement/README.md)
bound the four writer calls via slots 0x64e77a0 and 0x64e77a8 and checked
the initial PCs and ranges. This compares the entire compiler unwind records
for both drivers and their sink and final literal helpers, including the
stack rules. Each source section must reproduce its prior unplaced bytes
and the corresponding target body hash must still agree.

| ELF PC VA | code bytes | FDE VA | unplaced equal | placed equal |
|---|---:|---|---:|---:|
| 0x477e5c0 | 276 | 0xf00bc0 | 41 | 48/48 |
| 0x477e950 | 1766 | 0xf00c94 | 73 | 80/80 |
| 0x477f040 | 1798 | 0xf00ce4 | 73 | 80/80 |
| 0x477f750 | 362 | 0xf00d34 | 41 | 48/48 |

Runtime logs: [offline.log](offline.log) gives input hashes, tool versions,
object digest, CIE bytes and each original object offset, raw object FDE
and full matching target bytes in table order.

## Implementation and comparison

Two fresh builds of the MIT probe against licensed lz4_flex 0.11.6
produce the same object. [Replay](replay.py) selects the unique PC32
relocation to each code section in .rela.eh_frame. It checks the zero
addend and section symbol value, the original CIE backlink, range and
placeholder. With placement from .eh_frame_hdr the backlink becomes
FDE+4 minus the shared CIE VA 0xca6ed8, and the signed PC becomes
function VA minus (FDE+8). No masks. The 24-byte zR CIE matches directly.
The header supplies layout only. Its entries are outside the comparison.

Test results: 228/256 positions before placement and 256/256 after.
All eight single-address changes, exchanged driver records and 256
separate low-bit changes fail equality. The two driver CFI programs
agree with each other despite different code lengths.

## Reproduce

From repository root stage the archive and pyelftools per the
[previous packet](../compressor-placement/README.md#reproduce).
Python 3.12.3, pyelftools 0.32, GNU ar 2.42 and rustc 1.95.0.
Same edition 2021 rlib flags, 16 units, opt-level 3, overflow checks,
std, safe-encode, safe-decode and checked-decode. No Cargo resolution.

```sh
p=research/work-items/RE-012-i3911-b-lz4-dictionary/compressor-unwind
PYTHONPATH=work/lzproof/py python3 -B "$p/replay.py" >work/lzproof/unwind.log &&
cmp "$p/offline.log" work/lzproof/unwind.log
```

## Results and limitations

Controller can attach the four FDEs to the corresponding compressor
windows as metadata. No new code windows or gate change. The match
counter in this rlib has length 279 versus 385 at 0x477e7c0 and is
excluded. Caller poll extents and whole-image identity remain open.
Next check the referenced source location objects and path bytes.
