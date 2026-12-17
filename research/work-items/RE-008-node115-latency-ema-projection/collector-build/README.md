# RE-001 #3906 foundation — where does the collector choose storage?

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 511b5187a6dd00dc73bc374138cc0b427b5323de.

## Evidence

Change types: non-ui

Proof of change: Previously build_rows only handled the already ordered,
unique set case. Rows::from_projected now orders the 20-byte keys and
applies the existing last-row compactor before selecting storage. This
preserves the ordinary producer result. Duplicate inputs test the helper
in isolation and do not imply duplicate keys in a BTreeSet.

The only .text E8/E9 candidate into ELF VA 0x4d55b50 is the decoded
producer call at 0x5a71e00. The full 354-byte FDE in offline.log reads
length after projection. Below two rows it skips sorting. Through 20
it passes offset one to 0x53e5360. That routine compares 20 bytes via
memcmp at slot 0x64dfb50, shifting 32-byte records on strict less.
From 21 it calls through 0x64eb270 to 0x4f41090, the registered core
stable driftsort_main. Stability on the latter path is inferred from
the dependency match. Its internal comparisons were not all replayed.
All paths call 0x5b2e730 (collector-last-row), reload length, then take
the unsigned <=64 branch to deque shrink with minimum zero. Above 64
they pass an owning iterator ending at base + 32 * length to 0x5168480
and set bit 63 as the tree sentinel. See collector-line for consumption.

Runtime logs: offline.log contains complete target builder and insertion
disassembly, compiler builder disassembly and static relocation checks.
Two rustc invocations against the locked library agree. The borrowed
iterator probe clones its input and calls the new implementation. Its
366 bytes versus 354 preclude aligned comparison, improving isolation
over collector-linked's 3593-byte build. Cleanup, allocator, exact
input ABI and helper closure remain open. The actual referenced core
insertion symbol matches 253/257 raw and 257/257 after placing only
GOTPCREL +74. No masks. All 257 one-bit changes, a wrong GOT destination
and six wrong call displacements fail. records.json uses decoded byte
offsets into compiler.hex. Reuse node115-coll-w12-53e5360, no duplicate
registration or gate. Next compare the 0x5b80ea0 projection loop.

## Reproduce

Test results: tests.log records 23 passes per profile including 400
batch cases. The producer replay passed nine tests per profile and
changed only the line.rs digest in its stdout. The old line digest
ba8f31da2431d8da10581e79b0967e16bb851d570cacf26a14913012412d2559
is preserved in collector-producer/offline.log. The collector-line replay
matched before refreshing its live manifest. No captured execution.

From the repository root with the versions in offline.log run

```sh
p=research/work-items/RE-008-node115-latency-ema-projection
d=$p/collector-build
l=src/node115-latency-ema-projection
python3 -B "$d/check.py" | diff - "$d/offline.log"
for profile in dev release; do
  cargo test --offline --locked --manifest-path "$l/Cargo.toml" --profile "$profile" -- --test-threads=1 | sed 's/; finished in .*//; /^$/d'
done | diff - "$d/tests.log"
bash "$p/collector-producer/replay.sh" | diff -u "$p/collector-producer/offline.log" -
python3 -B tests/test_node115_latency_ema_projection.py
```

Additional replay of collector-linked/check.py moved the local producer,
build and consume symbols by +0x180 on this tree. Relative caller bytes
and both helper extents stayed unchanged. Its historical layout log is
retained. Absolute fixture addresses are build-specific.
