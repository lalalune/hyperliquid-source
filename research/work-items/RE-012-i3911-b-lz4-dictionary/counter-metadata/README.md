# RE-012 #3911 TCP writer match counter unwind and failure locations

Transport, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `d5442ca56a52c8f5b701618c3d00f5bfc6a1e7ce`.
Static offline comparison. No target or probe execution.

## Reproduce

Use [counter-thin](../counter-thin/README.md) staging, toolchain and
compiler flags. Add the rustc path remapping from compressor-locations
to the dependency and probe. Run from repository root with Python 3.12,
pyelftools 0.32, Capstone 5.0.7, GNU ar and rustc 1.95.0.

```sh
p=research/work-items/RE-012-i3911-b-lz4-dictionary/counter-metadata
PYTHONPATH=work/lzproof/py python3 -B "$p/check.py" >work/lzproof/metadata.log
cmp "$p/offline.log" work/lzproof/metadata.log
```

## Evidence

Change types: non-ui

Proof of change: the previous comparison placed the 385-byte counter at
ELF VA 0x477e7c0..0x477e941 and resolved five location addresses. Here
two independent remapped ThinLTO builds produce one identical object.
The unplaced counter hash stays fixed and all ten fields are resolved
again against #115. Its .rela.eh_frame PC32 entry identifies the FDE
at object offset 0x48. At target VA 0xf00c48 the CIE distance uses
FDE+4 minus 0xca6ed8 and the signed initial PC uses counter minus FDE+8
(i.e. counter - (FDE + 8)). No other bytes are adjusted.

Test results: unwind agreement rises from 69 to 76 of 76 bytes.
Five compiler location objects at 0x64970a8..0x6497120 and five
R_X86_64_RELATIVE entries at 0xcac38..0xcacb0 each match 120/120
bytes. The pointer words on disk are zero. Expected addends come from
unique NUL-terminated path placement at 0x44acb4, after following each
object's absolute relocation. All 316 individual low-bit flips, both
incorrect FDE address inputs and five wrong addends rejected. No masks.

Runtime logs: [offline.log](offline.log) contains raw source and placed
bytes, field VAs, versions, digests and control totals.

## Limitations

Attach to node115-w2-thinlto-477e7c0 as supporting metadata. Shared
path, CIE and text excluded from the 316-byte comparison. No new
coverage or gate request. Exact private build, panic helper contents,
writer poll extents and transport identity remain open. Next check the
RPC decoder and its outgoing copy and bounds calls under this profile.
