# RE-001 #11362 · Finishing recursive children

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d1dbdcd9904fe9ed9bf99d8c71de1db9e3d275c4. Scope is this packet.
Foundation, vendored-crates, rmp-serde 1.3.0 in orderbook / info-api context.

## Evidence

The sibling direct-order-callers and borrowed-order-record replays matched
their logs. They stopped at the sequence end calls. The 168-byte recursive
record at ELF VA 0x25ddab0 passes +48 to 0x260f920. Its children key
is at 0x459108 and both conditional tails select 0x21f6dd0. The current
RE-002-node115-rmp-collection-fields probe already has length eight.
The superseded wave3 length two is excluded.

Both 844-byte collectors call 0x25ddf30 on the buffered path. After
increment they store the count at rsp+48. On exhaustion three 16-byte
moves transfer rsp+16..64 to rsp+112..160, including count and outer
serializer at offsets 32 and 40. The finish calls at 0x21f6f19 and
0x2252339 therefore pass the count to distinct array header writers
0x25e7940 and 0x25e7c10. Negating the high-bit-only sentinel overflows
and skips a second header. Header failure skips the payload copy.
Zero payload length bypasses memcpy. The borrowed path dereferences
the outer writer once more and takes a distinct error path on carry or
finish_grow failure (0x227e367, payload 0x2600000003). The owned path
uses reserve at 0x227e2a6. This supports a fallible borrowed destination,
consistent with encode.rs SerializeSeq::end and FallibleWriter. Writer
identity from the +11 flag alone would be ambiguous. A fresh exploratory
to_vec(Vec<Record>) build produced a different 96-byte helper with one
tail jump. It is excluded from the comparisons.

## Implementation and comparison

Use existing Rust 1.95.0 ThinLTO specimens with their original licenses
and recipes. No fresh build claim. Each complete .eh_frame FDE is decoded
from .text (file offset VA minus 4096). Place S-4-P only at declared
four-byte compiler relocations, no masks. Also independently finish the
partially linked external-slots specimens. See offline.log for all
instructions, hashes, slot checks, placement offsets and negative results.

| VA | raw equal | current equal | placed equal | additional offsets |
|---|---:|---:|---:|---|
| 0x260f920 | 80 | 80 | 96/96 | 6 18 43 70 |
| 0x227e2e0 | 417 | 437 | 446/446 | 83 331 401 |
| 0x227e1b0 | 272 | 292 | 298/298 | 61 247 |

All 840 single low-bit changes and three redirected first edges fail.
Controller may upgrade these existing windows after reviewing placement,
with no new range credit. Raw exact 0/3, placed 3/3. Target bindings
do not predict final linkage. Dynamic symbol implementations, unwind
metadata, transitive code and the parent record remain open. No gate.
Next isolate callers that still lack an owner at this writer boundary.

## Reproduce

From root, Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools.
Static only. Reuse the sibling direct-amount ELF reader.

```sh
d=research/work-items/RE-001-node115-function-owners/borrowed-children-finish
python3 -B "$d/replay.py" >work/children-finish.log && cmp work/children-finish.log "$d/offline.log"
```
