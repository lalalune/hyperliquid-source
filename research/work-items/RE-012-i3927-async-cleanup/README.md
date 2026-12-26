# RE-012 #3927 · Cancellation across four suspension points

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. The one new node-runtime
window spans ELF VAs `[0x2ca4090,0x2ca427d)`, a complete 493-byte FDE.

## Scope

The witness asks which resources remain live when this future is
cancelled. Rust generates the outer switch, unwinding and drop glue from
four awaits. Inner layouts, flags and the order of field releases are
inferred. The two opaque one-byte locals model a flag cleared on exit
and a passive byte. Their original types are unknown. Poll behavior,
the application protocol, the owning future's name and the contents
of the opaque callees stay open. No callee or switch data is counted.

Two calls and four tail jumps across five FDEs reach this body.
The replay checks each edge. At `0x2c870bb` the caller passes the
object at +0x70. At `0x2c92a99` and `0x2c92aa5` a single owner selects
two different instances. Those edges pin the entry independently of
the output size.

## State and unwind evidence

The byte at +0x17e selects the four entries at `0x60b9c0`. For each
ET_REL table word at offset P the replay resolves the PC32 reference
back to this same function, subtracts P from the section offset and
checks the signed displacement from the table base in the ELF.

| State | Local entry | Live resources |
| --- | --- | --- |
| 3 | +0x2a | Tail to the [connect cleanup](../RE-012-i3911-transport-relocations-final/) at 0x2caaf60 with +0x188 |
| 4 | +0xbd | When +0x4d8 is 3, drop +0x1b0 then release the buffer at +0x198 |
| 5 | +0x40 | When +0x401 is 3, +0x200 selects +0x208 or the +0x240 item followed by the buffer at +0x218 and a clear at +0x201 |
| 6 | +0x77 | Both +0x218 and +0x210 must be 3 to release the tagged handle at +0x1a0 and the timer at +0x1b0 |

States 4 and 5 share the +0xd8 context and clear +0x17c after it drops.
A panic inside the nested cleanup still releases that context through
the call at +462. A panic in the normal context drop lands at +475
and clears the flag before resuming. The two last-owner Arc calls in
state 6 share landing pad +349, which releases the timer. The CIE,
personality, LSDA bytes, 12 call-site rows, types and action filters
agree. The ET_REL CFA tail carries exactly four extra DW_CFA_nop
alignment bytes. The repository's instruction-aware `trimmed` helper
checks this padding and the entire remaining CFA program.

## Placement and control

Raw equality is 421/493. All 417 bytes outside the 19 relocation
fields agree. The compiler supplies each field's kind, offset, symbol
and addend. The replay checks the instruction and zero placeholder,
then writes `binding - 4 - field VA` to each PC32, PLT32 or GOTPCREL
field. The placed candidate agrees over all 493 bytes.

The [Tokio timer study](../RE-002-node115-tokio-runtime-drops-link/)
provides a separate 136-byte match at 0x2ca0790, the ordered Arc
slot pair, panic slot and unwind target. The replay checks GOT values
and the dynamic symbol on the PLT jump. The other direct destinations
are explicit observed bindings checked against FDE boundaries. In
particular, the 141-byte helpers at 0x2c92940 and 0x2c91ef0 are
distinguished by their callers. Swapping them fails full placement.
These checks leave original link provenance open.

A separate build changing only the fourth outer guard from 3 to 2
preserves the function extent, fields, switch and unwind records but
differs at fixed offset 125. Tests also exercise every relocation's
template, kind, width and addend, both Arc roles and all four table
entries.

## Offline replay

From the repository root with Python 3, node #115 and Rust 1.95.0
with the x86_64-unknown-linux-gnu standard library installed, run

```sh
d=research/work-items/RE-012-i3927-async-cleanup
python3 -B "$d/replay.py" | diff -u "$d/offline.log" -
python3 -B -m unittest discover -s tests -p test_async_cleanup_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The replay uses two clean temporary builds and a third negative build.
Use `--write` to refresh records.json and placed.bin. The tests consume
the archived evidence without invoking a compiler. Neither the node
nor the witness is executed.
