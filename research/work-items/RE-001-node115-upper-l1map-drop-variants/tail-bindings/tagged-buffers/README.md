# RE-001 · Distinguishing three short buffer drops on node #115

Foundation, rust-core, #3906. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

After the [multi-buffer comparison](../vector-branches/), we examined
residual FDEs with a single indirect sized deallocation. The
[fixed sample](starts.txt) contains fifteen FDEs with no intersection
with registered windows at 66f8d938c. The
[residual census](../../../RE-001-node115-residual-twin-classes/) groups
some copies and the [vtable survey](../../../RE-001-node115-vtable-residual-attribution/)
lists 0x230c030. The present comparison supplies three compiler bodies,
checks the complete branches and independently tests the available size
and alignment evidence. The sample and layouts were informed by the target.

## What distinguishes these paths?

| Representative | FDEs | Bytes each | First return condition | Count / pointer offsets | Bytes per element |
| --- | ---: | ---: | --- | --- | ---: |
| Bytes | 5 | 27 | unsigned byte tag below 10 | 16 / 8 | 1 |
| Data | 2 | 31 | unsigned dword tag below 2 | 8 / 16 | 32 |
| Offset | 8 | 26 | zero capacity | 32 / 40 | 8 |

All paths return for a zero count. For Bytes the pointer precedes the
length, consistent with a boxed slice. For Data the capacity precedes
the pointer, and the shift by five scales allocation size. The unsigned
branches test lower bounds. Only the probe's valid discriminants justify
interpreting the remaining case as a single variant. The release's type
definitions and valid tag ranges are unknown.

Offset has no tag check. Ten R_X86_64_RELATIVE entries in .data.rel.ro
point to the eight Offset functions. In each case the following words
are 56 and 8 and the next relocated pointer names another complete FDE.
These candidate vtable headers corroborate size and alignment independently
of instruction matching. The probe statically checks size, alignment and
the field offset. Both 0x25f9e60 and 0x51c3e50 occur in two headers with
different following methods. Sharing drop glue alone cannot establish
trait identity or owner. No application type or first-party credit is claimed.

## Byte comparison

The [Rust probe](probe.rs) uses the previous sized allocator ABI. Each
complete object section has one four-byte GOTPCREL field, addend -4,
on the final indirect jump. All fifteen jumps independently resolve to
0x64df4a0, the unique relative slot for 0x635de30. No predicted address
enters the 84-byte compiler archive. The [log](offline.log) records
346/405 raw positions including one equal byte in the displacement at
0x5a4dd70. All 345 positions outside fields match. No full function
is raw equal. [Records](records.json) preserve symbols, hashes, differences
and candidate header locations.

Mutating each short branch displacement breaks masked equality. Mutating
the GOT displacement passes masking and fails the slot check. The regression
test also mutates each tag bound and rechecks the candidate header bytes.

## Replay

Use Python 3, Capstone 5.0.7 and rustc 1.95.0 with x86_64-unknown-linux-gnu
std from the repository root. No captured code is executed.

```sh
make fde-index
u=research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/tagged-buffers
python3 "$u/verify.py" >work/tagged-buffers.log
cmp work/tagged-buffers.log "$u/offline.log"
(cd "$u" && shasum -a 256 -c MANIFEST.sha256)
python3 -m unittest discover -s tests -p test_foundation_tagged_buffers_115.py
python3 tools/byte_window_overlaps.py
make catalogue-check
```

The optional --emit flag regenerates the archive, records, shard and
evidence pins. Run make catalogue after regeneration.
