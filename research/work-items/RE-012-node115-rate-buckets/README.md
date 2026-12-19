# RE-012 | When does #115 charge a key and what survives a rate reset?

Component `transport`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` plus the independent
[rate limiter](../../../src/net-utils/src/rate_limiter.rs) and
[boundary tests](../../../src/net-utils/tests/rate_buckets.rs).
This extends the [rate coordinates](../RE-001-node115-rate-limit-coordinates/README.md),
[request counter](../RE-012-node115-gossip-request-counter/README.md) and
[RPC dispatch](../RE-012-node115-gossip-rpc-dispatch/README.md) evidence.
No captured program, peer, configuration file or user fixture was used.

## Observed in the ELF

Addresses are virtual. [records.json](records.json) records the target
digest, FDE bounds, selected instruction bytes, calls, ELF slots, object
symbols, comparison hashes and relocation bindings. The replay checks
25 direct and four indirect calls. Analysis is bounded to these paths.

* The constructor at 0x4784414 caps the seconds input at 0x2a300 before
  multiplying by 1,000. The initial quotient uses 0x757b12c00 milliseconds.
  Owner +0x158 and +0x160 hold the divisor and last quotient. The
  comparison at 0x5a5ffeb selects a reset only on a strict unsigned
  increase. Equal and older buckets retain the accumulated state.
* At 0x5a5fffe and 0x5a62fb8 the IP paths call 0x5617370, then charge
  one against 1,000 and one against one respectively. At 0x5a5de24 the
  charge is the inclusive span against 10,000. All three call 0x59db3a0.
  At 0x595ee07 the second key path calls 0x5617fc0 and inlines charging.
  The wrappers time the two reset calls at 0x56173a8 and 0x5617ff8.
  The metric slice at 0x938671 reads `reset_counters`.
* The callback at +0x168 takes the 17-byte IP value. A true result exits
  before looking up the entry at +0x128. At 0x59db4c3 and 0x59db554 the
  last two words in a 40-byte slot receive the saturated total amount and
  request count. Both updates survive rejection.
* When the leading tag is one, 0x59db525..0x59db52f compares the total
  against the limit times the double at +8. Both unsigned operands are
  converted to binary64 before multiplication and comparison. Equality
  and unordered results skip the insert into +0x1d0. If the source at
  +0x28 is present, 0x59db5fb multiplies the limit by the word at +0x40.
  Overflow or a total at or below this product skips the +0x170 insert.
  Each map stores the original limit. Neither test decides admission.
* Only a total strictly over the input limit returns true at 0x59db629.
  The +0x1a0 set helper 0x4ef8bb0 returns one for an existing entry
  and zero for a new one. The jump at 0x59db655 skips repeated events.
  If +0x78 is present, the first excess converts the stored bucket
  through 0x14c2c50 and passes the date and key to 0x4e3ecc0.
* The two 653-byte resets use distinct collectors. They visit nonempty
  +0x170, then nonempty +0x1d0 if enabled, looking up usage by key.
  The callers immediately release each resulting allocation. The order is
  usage clear, multiplier clear, alert clear, optional refresh, then
  first-excess set clear. The call at 0x59db924 or 0x59dbbb4 reaches
  0x57d32a0 with the same caller record, `net_utils/src/rate_limiter.rs`
  line 131 column 20. The refresh checks UTC cadence before the timestamp
  lookup at 0x57d32f0. A newer timestamp reaches 0x50dd140.

## Reconstruction and comparison

`RateBuckets` uses the existing #115 bucket guard. The Rust names, map
types, optional three-reference rows, source and observer interfaces are
inferences. Injecting the timestamp allows deterministic rollback and
boundary tests. The older `RateLimiter` interface keeps its Instant window,
global budget and rejected byte total. Its per-IP decisions now count
rejected amounts and use strict alert thresholds. Global refusal precedes
per-IP accounting in this compatibility interface. The separate RPC
counter in node-runtime has its own comparisons.

The probe imports the actual rate limiter. It specializes it for IpAddr
and a hash input of exactly 20 bytes. The latter's domain is unresolved.
A projected 80-byte optional source and 176-byte optional output follow the
constructor copies around 0x47844d4 and 0x4784548 and the presence check
at 0x59db661. The probe's refresh callback occupies the error-pointer slot.
It exercises caller tracking without implementing file access. Only the
first output word's absence sentinel is required. The remaining output
layout, error handling, logger and reload implementation are outside this
comparison. The projected owner is 512 bytes. The build remaps the Rust
path prefix. Explicitly passing a caller location produced column 28.
Ordinary tracked dispatch reproduces column 20.

| Target FDE | Target bytes | Object bytes | Raw equal | Equal outside relocations |
| --- | ---: | ---: | ---: | ---: |
| 0x59db990 IP reset | 653 | 653 | 622 | 613/613 |
| 0x59db700 20-byte reset | 653 | 653 | 622 | 613/613 |
| 0x5b98500 IP collector | 1,414 | 465 | — | — |
| 0x5b6e420 20-byte collector | 1,249 | 1,230 | — | — |
| 0x4e527a0 IP hash | 404 | 404 | 390 | aligned |
| 0x4e52940 20-byte hash | 325 | 326 | — | — |

Two builds reproduced [rebuilt.hex](rebuilt.hex) and the records. For the
two first-party resets, 1,244 of 1,306 bytes agree raw and all 1,226
outside relocation fields agree. No reset matches raw. Each mask covers
ten four-byte x86-64 PC32, PLT32 or GOTPCREL fields from the saved object.
The verifier independently resolves the collector, refresh, caller
location, memset import and deallocator operands. Six changed instructions
fail the byte check. Six changed displacements survive masking and fail
the binding check. Key selection follows object relocations through
collection and hashing, including an outlined iterator step for IP and an
outlined hash write for the 20-byte key. Neither hash adds a new window.
Both collector extent failures are retained. These are bounded results.
Full component code and data identity remains open. No gate requested.

## Reproduce

The build compiles [net_utils/src/rate_limiter.rs](net_utils/src/rate_limiter.rs), a copy of
`src/net-utils/src/rate_limiter.rs` as of 86ce0279c2. Later edits to the shared file (d2df247734, efabef0e88,
bc80089d0f) move its lines, so the panic Location `rate_limiter.rs:131:20` no longer matches when the packet builds from
it; with the copy the replay output is the same as [validation.txt](validation.txt). The Cargo.lock was refreshed so the
locked offline build resolves again.

Run from the checkout root on Linux x86-64 with Rust and Cargo 1.95.0
(rustc 59807616e, LLVM 22.1.2), GNU binutils 2.47 and Python 3.14.10.
Use the locked offline packages, release ThinLTO, overflow checks and
unwind. Only the independently authored tests execute. TCP tests use
local loopback or in-memory streams. See the [selected logs](validation.txt).

```sh
p=research/work-items/RE-012-node115-rate-buckets
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
for d in work/transport115/a work/transport115/admit-b; do
  CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --manifest-path "$p/Cargo.toml" --offline --locked --release --bin rate-buckets -- \
    --remap-path-prefix=src/../net_utils=net_utils
  python3 -B "$p/replay.py" "$d"
done
export CARGO_TARGET_DIR=work/transport115/check
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --release --all-features
python3 -B -m unittest discover -s tests -p 'test_*rate_limit*115.py'
python3 -B -m unittest discover -s tests -p 'test_*transport*115.py'
python3 -B -m unittest discover -s tests -p test_first_party_byte_census_115.py
python3 -B -m unittest discover -s tests -p test_node115_catalogue.py
```

Tests cover exact limits, saturation, binary64 rounding, NaN, exempt keys,
clock rollback, the first rejected event, IPv6, interval capping, refresh
and per-key reset. The next question is how the error at +0x60 affects the
loaded multiplier and the complete 852-byte charge body.
