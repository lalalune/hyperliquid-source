# RE-001 #3913 — ValidateCrossSupportAddArgs Debug dispatch

Fees, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `69fc6d2a5f59a135b76c8bfbcfcb921b74dc2721`.
Does the parent use the borrowed formatter for all floating-point fields?

## Evidence

**Four fields share a direct f64 Debug method.** In the parent at ELF VA
`0x36ccc20..0x36cce6e`, the LEA at `0x36ccc95` loads RAX with
`0x646a1c0`. The method at +24 resolves by R_X86_64_RELATIVE to
`0x1688450`. This is the f64 Debug symbol in the
[sysroot comparison](../../RE-002-node115-std-formatters-link/linked-comparison.json)
and in the fresh object's R_X86_64_64 relocation. [Binutils output](tests.log)
checks the table loads, spills and method addends. The table remains live
in RAX across the intervening Discount pair, which uses RCX.

| Field | Offset from [RDI] | Data register | Table slot from RSP |
| --- | --- | --- | --- |
| add | 0x18 | RSI | 0x50 |
| cross | 0x20 | RDI | 0x60 |
| referral_discount | 0x28 | R8 | 0x70 |
| max_keep | 0x38 | R10 | 0x90 |

The direct method reads a double at RDI. The [previously identified](../README.md)
borrowed method at `0x46dc810` reads the pointer there first. After these
loads the remaining instructions agree, including the three effective
constant addresses and three tail destinations. A fresh borrowed helper
matches 127/127 bytes after resolving six object relocations.

The first three rate fields share `0x64690b0` with method `0x3d81880`.
Its loop spills the element pointer, steps eight bytes, passes the spill
address in RSI and table `0x6482140` in RDX to the entry call through
`0x64dfa40`. That table and the parent's referrer_keep table `0x6468e00`
both resolve to `0x46dc810`. This supports borrowed f64 formatting for
the list elements. Interchanging those tables changes the parent bytes.

## Comparison

[Fresh Rust](probe.rs) uses a derived formatter, explicit field order and
representative references. No archived body is an input. [Replay](replay.py)
compares two ThinLTO object builds and reuses the ten binding positions from
[the earlier comparison](../../RE-001-i3913-fees-serde-debug-refs/comparison.json)
as a baseline. [Raw results](offline.log) include the body hashes.

| Parent placements | Equal bytes of 590 |
| --- | ---: |
| Unlinked | 518 |
| Earlier ten | 558 |
| All eighteen | 590 |

New PC32 operands are the direct and borrowed tables at +0x78 and +0xc9
and six names at +0xfd, +0x155, +0x16c, +0x185, +0x1b7 and +0x1d3.
For duplicate method tables with null drop, size and alignment eight,
choose the closest to the unique Discount table. For field names exclude
substrings inside other field names and occurrences followed by colon-space,
then choose the closest to the unique parent name. These are layout
heuristics developed with the disassembly visible. The replay computes
destinations before comparing the parent. Each signed displacement uses
destination plus object addend minus operand VA. No masks. Reversing
the placements restores the fresh bytes. Both alternate tables, each
eight-byte destination shift and an opcode flip fail exact comparison.

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12.3, GNU binutils
2.42 and rustc 1.95.0. Only probe.rs is built. No produced or captured
executable runs. Transient builds use work/. The digest pins the ELF
section offsets used by the replay. Subtract 0x1000 from .text VAs and
0x2000 from .data.rel.ro VAs for file offsets. .rodata and .rela.dyn
use identical VAs and offsets. FDE extents bound the comparison, with
the complete parent prologue through return checked by the Rust match.

```sh
make fde-index
d=research/work-items/RE-001-node115-fees-discount-debug/parent-adapter
python3 "$d/replay.py" >work/parent-adapter.log
cmp "$d/offline.log" work/parent-adapter.log
bash "$d/test.sh" >work/parent-adapter-tests.log
cmp "$d/tests.log" work/parent-adapter-tests.log
! python3 -O "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Limits

One parent reference-placement result. No registry or gate change.
The list and Discount probe helpers measure 1052 vs 205 and 573 vs 293
bytes respectively. The parent match uses target helper bindings and
does not establish original declarations, list ownership, fee arithmetic,
complete helper equivalence or linked ELF identity. Next isolate the
list entry inlining decision while retaining its borrowed f64 dispatch.
