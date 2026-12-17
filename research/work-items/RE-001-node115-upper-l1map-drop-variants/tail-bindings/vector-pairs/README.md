# RE-001 · Two sized deallocations in fourteen node #115 drops

Foundation, rust-core, #3906. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At b16ed0fd5 no registered interval intersects these fourteen FDEs.

## Selection and limits

While following the [allocator used by the drop wrappers](../paired-objects/),
we examined short unregistered FDEs with a call and tail jump through its
GOT slot. The [start list](starts.txt) fixes a target-informed subset with
two buffer-like release paths. The offsets, strides and branch conditions
guided selection. Some addresses already appear in the
[residual twin census](../../../RE-001-node115-residual-twin-classes/)
and the two 49-byte entries are destinations in the
[alternate vote maps](../../../RE-001-node115-alt-vote-maps/) evidence.
Those references do not establish the types of these callees.

The [Rust probe](probe.rs) reuses the sized allocator declaration from
the earlier wrapper probe. Its C-layout aggregate controls the offsets of
two fields with drop glue. The remaining words are inert. The emitted
destructor reads capacity and pointer, skips empty allocations, computes
a size in bytes and supplies zero allocator flags. When both allocations
are released the first operation calls through the GOT and the second
tail-jumps through it. The two edges share the slot at 0x64df4a0 with
R_X86_64_RELATIVE addend 0x635de30. The slot is checked independently
of the byte comparison.

| Capacity offsets | Representative element sizes | FDE starts |
| --- | --- | --- |
| 0, 24 | 1, 24 | 0x2782670, 0x38fbf20, 0x4dfa0b0 |
| 0, 24 | 32, 8 | 0x38fa050, 0x43565d0 |
| 0, 24 | 72, 1 | 0x302b940, 0x3d0f000 |
| 8, 32 | 1, 16 | 0x2ee75d0 |
| 32, 56 | 1, 1, both optional | 0x230d020, 0x5954580 |
| 104, 256 | 8, 8, both optional | 0x23092a0 |
| 0, 24 | 1, 1, second ambiguous | 0x594f2a0 |
| 0, 40 | 1, 1, second ambiguous | 0x594d920 |
| 16, 120 | 1, 1, second ambiguous | 0x5957340 |

In the last three cases the second capacity test uses a signed
nonpositive branch. A borrowed-or-owned slice and an optional VecDeque
produce identical bodies and relocations. Keep both compiler symbols in
each record. Only one body per distinct byte string is stored. The nine
bodies occupy 481 bytes. The original types, field names, caller ownership
and whole-node layout remain unknown. No L1Map or first-party attribution.

## Comparison and controls

The [log](offline.log) covers 754 bytes. The unlinked compiler output
matches 650 positions, including eight coincidentally equal bytes inside
the 28 GOTPCREL fields. All 642 bytes outside the fields match. No whole
function is raw equal. No release addresses enter the compiler archive.
The verifier checks full instruction decoding, relocation kind, addend,
width and operand offsets. An opcode flip fails the masked comparison.
Changing either displacement survives masking but fails the slot check.

## Replay

From the checkout root with Python 3, Capstone 5.0.7, rustc 1.95.0 and
x86_64-unknown-linux-gnu std. The compiler emits objects only. Captured
code is never executed.

```sh
make fde-index
v=research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/vector-pairs
python3 "$v/verify.py" >work/vector-pairs.log
cmp work/vector-pairs.log "$v/offline.log"
(cd "$v" && shasum -a 256 -c MANIFEST.sha256)
python3 -m unittest discover -s tests -p test_foundation_vector_pairs_115.py
python3 tools/byte_window_overlaps.py
make catalogue-check
```

To regenerate the archive, records, shard and evidence pins run
`python3 "$v/verify.py" --emit` and `make catalogue`.
