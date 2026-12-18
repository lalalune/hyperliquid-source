# RE-012 #3927 | What survives timing the live greeting read?

Node-runtime on Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison based on c50f97b5a3 plus the
[replica readers](../RE-012-node115-replica-counter-5648a30/). All addresses
are ELF VAs and ends are exclusive. No captured execution or gate change.

## Evidence

The live reader at 0x4fc0160..0x4fc08ab has FDE 0x1313f58. It is called at
0x4f24af8 and 0x4f252c6. The path to these sites through 0x5649060 is
documented in the [reader map](../RE-008-node115-panic-window-readers/).
At 0x4fc01ec the successful shared acquisition adds 16 at runner+0x6a8.
The sentinel 1000000000 at +0x128 selects the untracked route. Both
routes consult the worker slot via 0x5a39880 and compare +0x110 of the
worker with +0xb48 of the second captured runner. Calls to 0x4f09cd0 and
0x59e8790 take the address at +0x6b0. On the equal path, 0x4fc02b3 and
0x4fc0431 load the pointer at +0xb00 and store the three words at record
offsets 0x10, 0x18, 0x20 into output offsets 0x18, 8, 0x10. The tag word
is 2^63. These stores leave most of the 160-byte result unspecified.

The tracked path copies 160 bytes at 0x4fc0480 before sampling +0x118.
After the delay calculation and release at 0x4fc059b, a 176-byte copy
at 0x4fc0666 places the result at rsp+0x90. Two timing doubles go at
rsp+0x80 and +0x88. The conditional sample at 0x4fc06a0 uses 50. Its
cleanup at 0x4fc07ef passes rsp+0x80 to 0x4f30d10. That function tests
the word at +16 and exits on a negative value. A positive value takes
the deallocator at slot 0x64df4a0 with the pointer at +24. Both zero
and positive paths pass +40 to 0x4f33bb0. The other two cleanups use
offsets 0, 8 and 24. The exception table and call sites therefore
distinguish the timed tuple from the bare value and the delayed pair.

## Implementation and comparison

[Probe](view.rs) uses the prior reader's 160-byte live model and a
40-byte snapshot with Arc<Live>. It models [lock timing](../RE-012-node115-lock-profiles/)
with a guard consumed by the callback. It uses the repository's locked
rayon-core 1.12.1 ThreadPool::install on the live branch. [External
calls](calls.rs) and the snapshot dispatcher stand in for potentially
unwinding callees. The assertions and sample values model call boundaries
only. The inferred Rust types, memory ordering and names remain hypotheses.

| Target interval | Object role | Raw equal | Outside fields |
| --- | --- | ---: | ---: |
| 0x4f30d10..0x4f30d3c | drop (f64, f64, (Live, Option<f64>)) | 38/44 | 36/36 |
| 0x4f34450..0x4f3447b | drop Live | 35/43 | 35/35 |
| 0x4f2d8c0..0x4f2d8eb | drop (Live, Option<f64>) | 37/43 | 35/35 |

[Replay](census.py) checks all three unique FDEs, CFI programs except
placement fields, absence of LSDA, caller bytes, target digest and complete
STT_FUNC ranges. The two four-byte fields in each drop correspond to the
indirect deallocation and direct tail jump above. Each displacement must
resolve to its observed target. All 130 single-bit changes and six length
changes fail. Only the first row is proposed for rust-core credit. The
43-byte twins already appear in [transport](../RE-012-node115-transport-abci-decode/).

The live reader has 1602/1867 raw equal bytes. Its CFI program and 128
LSDA bytes at 0x386e54 agree. The code fails relocation qualification.
The diagnostic pairs 51 object fields with native fields at the ends of
corresponding decoded instructions. A memcpy operand moves from +809 to
+802 decimal. The other 50 retain their offsets. After removing those
operands in separate instruction streams, the 350 instructions differ
by four moves. Both stores of the last output word move across the vector
copy. A load of the writer marker moves across the tracked copy and a
delay load moves across an address calculation. The writer could change
during that copy. Instruction correspondence gives no timing equivalence.
Capturing only the record in the worker produces 1874 bytes. Preserving
the three input words in order gives 1867 bytes with different loads.
Both alternatives are rejected.

The snapshot reader at 0x4fc2330 has two observed callers at 0x4f27a48
and 0x4f28216. Its object is 1576 vs 1585 bytes. The snapshot drop at
0x4f30670 is 98 vs 110 bytes. No reader or snapshot credit. [Records](census.json)
contain all six source exports in [binary](bodies.bin) order. Source
relocations and observed destinations do not predict final link placement.
Remaining work includes the exact observer ABI, concrete payload, helper
and data closure, CIE and integrated build. Next isolate the ordering of
the writer load relative to the tracked result copy.

## Reproduce

From the repository root on Linux x86-64 with cached locked dependencies.
[Build](build.sh) uses four CGUs, ThinLTO, checked overflow and a no-op
linker. [Offline results](offline.log) include tool versions and controls.
Use fresh output paths. Add --write to the first comparison to regenerate.

```sh
d=research/work-items/RE-012-node115-timed-greeting-4f30d10
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml -j4
CARGO_TARGET_DIR="$PWD/work/ray12" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-002-node115-deps-wave-join-owners/Cargo.toml -p rayon-core
for i in a b field order; do
    mode=$i
    case "$i" in a|b) mode=both;; esac
    bash "$d/build.sh" "work/pool12$i" "$mode"
done
python3 -B "$d/census.py" --builds work/pool12a work/pool12b --controls work/pool12field work/pool12order
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_abci_greeting_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
