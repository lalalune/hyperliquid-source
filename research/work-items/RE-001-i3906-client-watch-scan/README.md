# RE-001 #3906 · Client watch iteration on Linux x86-64 node #115

SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [original timing model](../RE-001-i3906-foundation-client-monitor/)
covered one fixed limit. This extends [ClientMonitor](../../../src/node115-base/src/client_monitor.rs)
to the callback result at 0x1566881. In particular, which values survive
scaling and which objects survive a restart?

## Observed in the 6,334-byte FDE at 0x1565f40

[Selected instructions](target.tsv) are from a complete Capstone 5.0.7
Intel-syntax decode at the original virtual addresses. [Replay](replay.py)
also checks the earlier decision points, ELF slots and the exception table.

* The minute-zero branch skips the hook. Otherwise the hook receives the
  date in EDX and the hour in ECX. An empty result goes to 0x1567058.
  R12 points one record past the current watch. Its stride is 40 bytes.
  At 0x156691f the load from R12 minus eight takes the last eight bytes.
  Each iteration reads the clock at 0x1566954 before testing grace.
* A nonzero byte at entry offset 0xa9 branches to 0x1566dc4, bypassing
  **both** multiplication and filtering. With zero there, the increment
  at 0x1566d22 leaves the all-ones count saturated on wrap. The unsigned
  minimum with three is converted to binary64 and multiplied by the limit.
* Let `b` be the product's bits and `m` its magnitude bits. The sign test
  first discards negative values. The comparison at 0x1566d91 keeps
  `((m - 2^52) mod 2^64) >> 53 < 1023`, admitting exponents 1 through
  2046. At 0x1566db3 the separate unsigned test on `b - 1` admits exactly
  positive subnormals. At 0x1566dbc zero magnitude skips the replacement
  store, preserving either sign of zero. Thus the scaled path maps negative
  nonzero, infinite and NaN products to positive zero.
* The two unsigned-above branches treat equality differently. Elapsed
  equal to the limit reaches the age call. Age equal to the limit falls
  through to the next watch. Unordered comparisons also fall through.
  Age errors and stale values call start with 2 and 1 respectively.
  Neither takes another elapsed sample for this entry. The path release
  at 0x1567052 precedes a loop over the untouched tail at 0x1567095.
  The vector allocation is released at 0x15670cf when capacity is nonzero.

## Cleanup and Rust interpretation

[Exception table results](comparison.json) distinguish failure inside
start with argument 2 (landing at 0x156767b) from failure with 1 or while
destroying the error (0x1567676). Only the former calls through the error
object at 0x1567685. Both reach the current path release, iterator cleanup
at 0x156776a and entry cleanup at 0x15677a0. The normal error call at
0x1566fb9 likewise follows the restart. The Rust match binds the error
until the restart and its clock reads have finished.

`poll_watches` handles one enabled entry per call. It uses caller-supplied
UTC, file or tree ages, a watch list and successful start effects. The
[production hook](../RE-001-i3906-dec25-production-watched/) returns one
file with limit 1,800 and scaling enabled. Arbitrary lists and unusual
binary64 values are boundary controls. The target's other constructors,
process effects, diagnostics, failed starts and invalid clocks remain
outside this model. The previous decision-only API remains available.

## Compiler checks

[Build script](build.sh) reuses the previous independent MIT probe, locked
offline Rust 1.95.0, release ThinLTO, 4 base and 16 root codegen units.
The variants cumulatively borrow the saved timestamp, destructure the
watch and substitute the base crate's limit calculation. Two clean builds
reproduced [the raw records](records.json). All three keep the prior
2,533-byte start control, four calls with arguments 0, 3, 2, 1 and distinct
error and stale landing pads. Only four-byte ELF relocation fields are
skipped for code comparison. Unwind comparisons have no new masks.

| Probe | Bytes | Fields | First differing byte | Unwind differences |
| --- | ---: | ---: | --- | --- |
| Previous bound error | 6,351 | 185 | +0x11 | range, LSDA |
| Borrow | 6,447 | 185 | +0xd | range, CFA, LSDA |
| Destructure | 6,479 | 186 | +0x11 | range, LSDA |
| Scaled | 6,527 | 182 | +0x11 | range, LSDA |

Neither source change eliminates the extra stack moves. The scaled probe
also moves the argument-3 call ahead of the watch loop. No new code
match, helper placement, unwind verdict or identity gate is claimed.
The next open question is the lifetime of the temporary path and limit
around 0x156690b and the per-watch clock conversion.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) includes 328 default base tests, 345 with Tokio supervision and eight Python tests. The repository verification command stopped at the existing EVM RPC packet digest mismatch.
- Proof of change: [Rust controls](../../../src/node115-base/tests/client_monitor.rs) check hook input, per-watch grace, empty results, early exit, bypass and lifetime during unwind. The internal test samples all sign and exponent combinations with four fractions and five counters. [Replay controls](../../../tests/test_foundation_client_watch_scan_115.py) perturb arithmetic, branch directions, cleanup, stride, object bytes and relocations.
- Runtime logs: [Reconstructed Rust and static comparison results](offline.log). No captured process or generated process probe was run.

From the repository root with cached dependencies, run the following.

```sh
p=research/work-items/RE-001-i3906-client-watch-scan
out=$(mktemp -d)
bash "$p/build.sh" "$out/objects"
python3 -B "$p/replay.py" --objects "$out/objects"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_client_monitor_115.py tests/test_foundation_client_watch_scan_115.py
cargo +1.95.0 test --offline --locked -j4 --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 test --offline --locked -j4 --manifest-path src/node115-base/Cargo.toml --features tokio-supervision
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
