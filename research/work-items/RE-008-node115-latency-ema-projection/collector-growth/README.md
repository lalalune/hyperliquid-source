# RE-001 #3906 foundation — which growth path does the filtered vector take?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0cc8610e39ba507b2e4482f69edcc581552ee184.

## Evidence

Change types: non-ui

Proof of change: The parent report stopped at the growth arguments.
This connects the projection loop to both complete alloc helpers,
checks the executed fixture's linked destinations and measures capacity
against the existing Trackers::collect_keys path.

The caller at ELF VA 0x4d55b90 enters 0x5b80ea0. Its first hit requests
128 bytes via slot 0x64df480 and initializes capacity four. At 0x5b81018
a full buffer takes the call at 0x5b81034 with additional one, alignment
eight and stride 32. In 0x5963a10 the length addition checks carry and
the two unsigned maxima select max(length+1, 2*capacity, 4) for this
stride. The call at 0x5963a6f passes that count to 0x5963650. Multiplication
overflow or size above 2^63 minus alignment returns failure. For an existing
allocation with alignment eight and at least 256 requested bytes, the
tests at 0x5963697..0x59636ab select slot 0x64df588 (relative addend
0x635a7a0), consistent with realloc. The first such call grows four
rows to eight. A null pointer propagates failure to the handler through
0x64df498. Success stores the pointer and capacity, then the collector
reloads the pointer before writing the row. Names follow the compiler
comparison. Native allocator implementations and failure execution remain
open. No captured execution.

Runtime logs: offline.log retains FDEs, focused disassembly, GOT addends,
compiler relocations, fixture calls and both runs. The isolated offline
probe uses the allocator profile from RE-009-node115-storage-abci-jemalloc-thinlto-byte-matches.
It reproduces the four distinct jemalloc call fields. No production
dependency changed. The Keys wrapper keeps next out of line. The closure
unwraps valid synthetic projections. No assertion payload claim.

Test results: Two separate locked ThinLTO builds agreed on all three
object bodies. Each executed 16 hit counts with interleaved misses and
compared every projected row and capacity to the library. Boundary hits
5, 9, 17, 33 and 65 grew to 8, 16, 32, 64 and 128. The collector is
560 versus 558 bytes, with different key iteration and capture handling.
No aligned score. Reserve is 132/142 raw and finish_grow 221/233.
All 375 bytes match after placing seven verified fields. Each one-bit
control and seven incorrect destinations fail. No masks. See records.json
for decoded offsets into compiler.hex, full hashes and destination labels.
Keep existing rust-alloc windows 0x5963a10 and 0x5963650 once. No gate
or new registration. Next isolate the second-hit iterator back edge.

## Reproduce

Run from repository root with the locked crates cached, Linux x86-64,
rustc 1.95.0, native C build tools, Python, Capstone and binutils as in
offline.log. Start with unused work/i3906/growth-a and growth-b for
independent builds. Later runs can reuse Cargo output. Local linked
addresses and symbol hashes are build dependent.

```sh
g=research/work-items/RE-008-node115-latency-ema-projection/collector-growth
cargo fmt --manifest-path "$g/Cargo.toml" -- --check
python3 -B "$g/check.py" | diff - "$g/offline.log"
(cd "$g" && sha256sum -c MANIFEST.sha256)
```
