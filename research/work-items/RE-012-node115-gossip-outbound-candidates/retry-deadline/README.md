# RE-012 #3927 · When does the live search start its five seconds?

Component `node-runtime`, Linux x86-64 #115, linked ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [worker](../../../../src/node-runtime/src/peer_sync/worker.rs) already
requests the full delay after discovery. The [prior schedules](../../RE-012-node115-gossip-nv-worker/search.py)
stub the sleep constructor and return scripted readiness. This packet
follows the missing transition from discovery suspension to the first
timer registration and checks subsequent retries against the existing Rust.

## Evidence

Change types: non-ui

Proof of change: [Selected instructions, dispatch words, relocations and
arithmetic](target.log) from [trace.py](trace.py). F denotes the caller
future at 0x5a82670. Field meanings are inferred from the [search](../README.md)
and the instruction flow below. FDE extents bound the disassembly only.

* At 0x5a859c5 disabled discovery goes to 0x5a869dd. Otherwise RPC poll
  0x5a85a2c uses F+0x2c0. Result 0x45 saves selector 4 at F+0x2a8.
  Tables 939ab4[3], 939b60[3], 939b70[4], 939b98[3] return to 0x5a85a16.
  The retry sleep does not yet exist. The error exit at 0x5a86620 and
  cleanup after peer processing at 0x5a869c3/c8 join the disabled path.
* 0x5a869f2 copies two 5.0 values to F+0x2b0/+0x2b8. The live input
  comes from the **separate** scalar load at 0x5a86a00 from 0x4593d0.
  It overwrites F+0x2c0. With F+0x338 zero, 938f64[0] enters the
  [duration conversion](../../RE-001-async-duration-step-2f760-115/README.md)
  with exactly (5 s, 0 ns) as its result.
* Slot 64e13a0 leads to 0x5cf2150. Only here does 0x5cf216f sample
  clock_gettime(1) through 0x5c842e0 and slot 64e1248. On ordinary
  nonoverflowing inputs the builder stores (sample.s + 5, sample.ns)
  at output+0x60/+0x68. The copy from rsp+0x80 to the inner future+0x68
  places that pair at **F+0x328/+0x330**. Any time spent discovering
  or cleaning up shifts the sample. It consumes none of the five seconds.
* Slot 64e0858 polls F+0x2c8. With marker 2 at F+0x2d8 and available
  poll budget, 0x5cf2e06 replaces the marker with 0 or 1 and 0x5cf2e46
  passes the saved pair to 0x5cead40. For a zero driver origin the
  [registration arithmetic](../../RE-005-node115-predicate-chain/README.md)
  adds 999,999 ns before truncating to milliseconds. Sample (7,999000001)
  gives deadline (12,999000001) and tick 13000. One ns earlier gives
  tick 12999. The script evaluates both from the instruction immediates.
* Pending saves selector 5. Tables 939b70[5], 939b88[3], 938f64[3]
  enter 0x5a86a17 then 0x5a2f976, bypassing both initialization and the
  constructor. The changed marker skips registration at 0x5cf2dc1.
  Ready jumps to shuffle at 0x5a86a77. Another failure constructs a
  fresh timer, even when the first deadline fell between ticks.

Test results: [The new offline test](../../../../src/node-runtime/tests/gossip_retry_deadline.rs)
drives the unchanged worker with a scripted monotonic clock. A successful
empty reply and a lookup error both suspend through five seconds, then
arm once at 7.999000001 s. Multiple pending polls retain the timer. A
new failure at tick 13000 gives an 18 s deadline. Disabled discovery
gives 5, 10 and 15 s. No sockets or real sleeps are involved.

Runtime logs: [Controls and normal run](offline.log) record source hashes,
revisions and stable 1.97.1. Negative runs change only the supplied test
clock or tick calculation. Using the first failure origin gives two attempts
at discovery completion. Reusing zero every time trips the three-attempt
guard. Flooring the tick permits attempt two at 12.999999999 s. These
are rejected hypotheses, not failures of main. Dependency warning output
is omitted.

## Reproduce from repository root

After `make fde-index`, use Python 3.12.3 and GNU objdump 2.42.

```bash
set -eo pipefail
d=research/work-items/RE-012-node115-gossip-outbound-candidates/retry-deadline
python3 -B "$d/trace.py" | diff -u "$d/target.log" -
w=work/w7/retry-deadline
mkdir -p "$w"
TMPDIR="$PWD/$w" cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir work/w7/build --test gossip_retry_deadline --quiet -- --nocapture --test-threads=1
```

For each negative run apply one substitution to the test in a disposable
checkout and repeat the Cargo command, starting from the original each time.

```text
s/clock.load(Relaxed) + u64/(if deadlines.lock().unwrap().is_empty() { 0 } else { clock.load(Relaxed) }) + u64/
s/clock.load(Relaxed) + u64/0 + u64/
s/deadline.div_ceil(1_000_000)/deadline \/ 1_000_000/
```

Static scope only. The tick is a registration input. Exact wake time,
driver contention, budget exhaustion, clock errors and overflow fallback
remain outside the fixture. No captured execution, equivalence or gate
claim. Next check how the driver treats an already elapsed registration.
