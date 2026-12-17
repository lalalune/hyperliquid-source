# RE-001 · Three to six conditional buffer releases in node #115

Foundation, rust-core, #3906. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At 0d23d4e2f none of these seventeen FDEs intersects a registered window.

## Selection and prior work

Starting from the allocator slot in the [two-buffer study](../vector-pairs/),
we examined short residual FDEs containing repeated indirect releases.
The target informed the [fixed cohort](starts.txt), capacity offsets and
element sizes. The [probe](probe.rs) uses the same sized allocator ABI
and seven C-layout Rust aggregates with ordinary compiler-generated drops.
Only the drop layout is modeled. Field names, concrete types, application
ownership and a whole-node link remain unknown.

The [residual twin census](../../../RE-001-node115-residual-twin-classes/)
already groups several copies. The [IndexMap study](../../../RE-002-node115-indexmap-swap-link/)
used 0x3ddd9f0 as a cleanup destination. Its 90-byte body matches Four.
At 0x3d11360 the FDE starts exactly where the earlier
[lifecycle helper](../../../RE-008-node115-lifecycle-std-callees/) ends.
We excluded 0x59474d0 because the [order book study](../../../RE-006-i3915-orderbook-core-drops-and-lookup/)
already supplies a complete compiler comparison. No L1Map or first-party
credit is claimed.

## Observations

| Layout | FDEs | Body bytes | Capacity offsets (decimal) | Representative element sizes |
| --- | ---: | ---: | --- | --- |
| Compact | 1 | 70 | 32, 56, 80 | 1, 1, 1 |
| Spaced | 1 | 70 | 16, 40, 80 | 1, 1, 1 |
| Triple | 1 | 85 | 0, 24, 48 | 40, 16, 16 |
| Four | 8 | 90 | 0, 32, 64, 88 | 1, 1, 1, 1 |
| Wide | 4 | 117 | 64, 88, 112, 136 | 32, 40, 16, 16 |
| Five | 1 | 118 | 16, 48, 80, 104, 160 | 1, 1, 1, 1, 1 |
| Six | 1 | 135 | 0, 24, 48, 72, 96, 120 | 1, 1, 1, 1, 1, 1 |

Compact and Spaced have identical lengths and relocation positions. Their
first two capacity loads distinguish them even after masking. In Wide the
40-byte stride comes from shifting by three and multiplying by five with
LEA. The final test in Six uses JLE, consistent with an optional buffer
whose absent representation has the sign bit set. The other 67 tests use
JE. Each taken branch skips exactly one release, reaching the next capacity
load or the final POP and RET. The last nonempty path tail-jumps.

All 51 indirect calls and 17 jumps resolve to slot 0x64df4a0, the unique
relative relocation with addend 0x635de30. The slot is checked separately.
The compiler archive contains only the seven unmodified sections (685 bytes).
No node-derived displacements enter the comparison source. Of 1,666 bytes,
1,405 match directly, including 11 equal bytes within the 68 four-byte
GOTPCREL fields. All 1,394 bytes outside the fields match. No whole FDE
is raw equal. See the [per-function log](offline.log) for the skip targets
and [records](records.json) for symbols, hashes and difference offsets.

## Replay

Use Python 3, Capstone 5.0.7 and rustc 1.95.0 with the Linux x86-64 std
target. Run from the checkout root. No captured code is executed.

```sh
make fde-index
z=research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/vector-branches
python3 "$z/verify.py" >work/buffer-chains.log
cmp work/buffer-chains.log "$z/offline.log"
(cd "$z" && shasum -a 256 -c MANIFEST.sha256)
python3 -m unittest discover -s tests -p test_foundation_buffer_chains_115.py
python3 tools/byte_window_overlaps.py
make catalogue-check
```

A mutated short branch fails the masked comparison. Changing a GOT
displacement survives masking and fails destination validation. The
optional --emit flag rebuilds the archive, records, shard and pins.
Run make catalogue after regeneration.
