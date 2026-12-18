# RE-002 #3929 · Hyper write-zero sites, one dispatch per caller

RR04 ELF integration, Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `c950e84a5c` plus [pipe reset](../RE-002-i3929-elf-pipe-reset/README.md).
These are static dependency and data observations. No registry or gate change.

## Why two sites share the same template

The [event scan](../RE-002-i3929-elf-tracing-events/README.md) left
eight paths open across four FDEs. In each, a jump merges two different
arguments before the same call to 0x5d004c0. Both use the 45 bytes at
0x4335d6 for the byte count remaining after a zero write, the same GOT
slot 0x64df6c8 for Display at 0x1689420 and the same local Value table.
The stronger discriminator is the producer of the count at RSP+0xa0 in the first three callers.

* GOT 0x64e0810 selects site 0x64f3478, metadata 0x645dd50 and
  hyper-fork proto/h1/io.rs line 316. RDI comes from RSP+0xb0 and
  WriteBuf::remaining returns the count in RAX.
* GOT 0x64e0808 selects 0x64f34c0, metadata 0x645deb8 and line 340.
  This path subtracts the qword at base+0x38 from base+0x30, where
  base comes from RSP+0x48. It calls VecDeque::iter into RSP+0x28,
  then fold with ESI cleared. The difference held in R13 is added
  to RAX. Both subtraction and addition have JB edges out of the path.
  The same fold is reached from the other site's remaining helper at
  displacement field +140. All four pairs agree on that destination.

| FDE and length | remaining | iter | fold | Value | dispatch |
| --- | --- | --- | --- | --- | --- |
| 0x14f7200, 4713 | 0x14fbbb0 | 0x152e360 | 0x159a9e0 | 0x63fb0b8 | 0x14f81c4 |
| 0x175a970, 4758 | 0x175d760 | 0x16e75c0 | 0x1725530 | 0x640f3f0 | 0x175b954 |
| 0x2e28870, 4501 | 0x2e414e0 | 0x24cdb40 | 0x25169f0 | 0x6451d80 | 0x2e29788 |
| 0x2e277c0, 4263 | 0x2e415a0 | 0x24cdb40 | 0x2517130 | 0x6451d80 | 0x2e285f6 |

In the third caller the flattened path preserves RSP+0x78 in RBX, then
RBP, before storing it at RSP+0x38. The logged prefix from 0x2e292dd
includes the write at 0x2e29345. The first two callers use RSP+0x70
and jump to a common LEA. On both fork paths the script checks the event
at RSP+0x28, set, entry, key, metadata backlink, message argument
and Value method 0x5d00090. A one-byte shift in each producer target
fails independently. These are selected normal-edge paths, assuming
enabled sites, nonempty fields, no overflow, ordinary stack ownership
and SysV register preservation. No path feasibility or general alias
claim. The symbolic inputs buf, queue and base denote stack loads.
Their origins and full type layouts remain open.

The fourth caller is the vendor counterpart. GOT slots 0x64e8818
and 0x64e8820 select 0x64f2380 and 0x64f23c8 with metadata
0x64560c8 and 0x6456230 at io.rs lines 322 and 346. The normal
path loads RDI from RSP+0xa0. The flattened path loads its base
at RSP+0x70, uses offsets +0x70 and +0x78, takes the queue from
RSP+0x78 and projects into RSP+0x18. Both place the count at
RSP+0x98 and use the set at RSP+0x58 with the event at RSP+0x18.
Despite sharing the iterator, Value table and literal with 0x2e28870,
the two callers resolve different remaining and fold destinations.
The compiled records and source paths distinguish the implementations.

## Compiler and ELF evidence

Both compiled Buffered::poll_flush candidates have 2349 bytes. Their fields
+1489 and +1789 select the poll_flush and poll_flush_flattened site
objects, +1641 and +1987 share the literal, and +1678 and +2024 share
the table. All four caller extents differ. Their raw path instructions
and complete FDE hashes are logged separately, without caller credit.

The [foundation analysis](../RE-001-node115-part-foundation-27-proof/README.md)
already explains the first projection and the four fold cases.
Here the same compiled helper records link eight event arguments to
four distinct pairs of switch tables and their failure Locations.
Each 380-byte fold uses PC32 fields +44 and +215. Each selects
one half of a 32-byte section. The eight signed dwords are relative
to the start of their respective halves. Subtracting the local cell
offset from each object addend yields code offsets 62, 144, 80, 128
and 237, 320, 256, 304. Using the first base for the fifth entry
misses by 16. The checker verifies every destination against the
compiled label and a decoded instruction boundary.

| Switch bases | remaining subtraction and addition Locations | fold addition and subtraction Locations |
| --- | --- | --- |
| 0x468594, 0x4685a4 | 0x63fb888, 0x63fbca8 | 0x63feb88, 0x63fbbb8 |
| 0x47ef88, 0x47ef98 | 0x640f410, 0x640f918 | 0x64101d0, 0x640f828 |
| 0x5ef568, 0x5ef578 | 0x6451e08, 0x6453010 | 0x6444020, 0x644f290 |
| 0x5ef588, 0x5ef598 | 0x6451da0, 0x6453028 | 0x6444020, 0x644f260 |

The first three rows share four positions, io.rs 518:9 and 626:9,
core accum.rs 204:1 and hyper-fork encode.rs 295:9. The fourth row has separate vendor locations except for the shared accum.rs record. The GOT slots
0x64df848 and 0x64df520 point to subtraction and addition panic
helpers at 0x1681e40 and 0x1681da0. Their compiled FDEs agree
outside fields. The comparison includes 26 distinct file-image
records (1032 bytes, 50 dynamic pointer slots), plus the eight switch
tables (128 bytes). Object bytes are compared before relocation.
The four metadata links at +72 are checked as part of the key,
without re-comparing their transitive Callsite methods here.

[offline.log](offline.log) uses ELF VAs. Subtract 0x1000 for .text,
0x2000 for RELRO and GOT, 0x3000 for .data, zero for .rodata.
Event rows give site, path start, dispatch, vtable, five RSP offsets
(set, entry, key, message, arguments) and calls. Body rows use the
pipe packet format, including unwind check, hashes and every mask
(offset/type/addend, four bytes each). Three raw-equal iterator
extents and twelve relocation-only comparisons give 2726/2925 equal
raw bytes and 2721/2721 equal outside fields. This covers 15 target
FDEs, seven distinct unlinked byte strings. These witnesses overlap
existing dependency work and do not increase registered coverage.
Adding the eight distinct pairs to 895 gives 903/912. The remaining
nine, outer callers, deeper panic and formatter edges and whole ELF
identity remain open. Next follow the two paths to 0x64f34f0.

## Replay

Follow the pipe packet for the two pinned offline build pairs and
tool versions. Run from the repository root. The script replays
and checks the pipe log first. No execution of captures or probes.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-write-zero
for d in A B; do
  python3 -B "$p/check.py" "work/thin12$d" "work/vend13$d" >"work/zero14$d.log"
  cmp "$p/offline.log" "work/zero14$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
