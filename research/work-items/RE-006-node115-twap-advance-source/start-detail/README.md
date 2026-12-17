# RE-006 #3915 TWAP start detail and insertion boundary

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base eb83f61b11b078b15aefc7710a119d1546421598.
Which quantities require valid metadata before a start event can be queued?

## Reproduce at checkout root

```bash
set -eo pipefail
d=research/work-items/RE-006-node115-twap-advance-source/start-detail
bash "$d/run.sh" work/i3915 | tee work/detail-tests.log
diff -u "$d/detail.log" work/i3915/detail.log
sha256sum --quiet -c "$d/MANIFEST.sha256"
sha256sum --quiet -c "$d/../MANIFEST.sha256"
```

Change types: non-ui
Test results: tracker 14 debug and 14 release, engine 27 debug, fmt and
make verify passed. catalogue-check reported stale shared README.md (catalogue.log).
Clippy passed. Replayed parent static verification and 6000 calendar
vectors before refreshing its live lib.rs digest. Prior lib.rs SHA-256
a6fe4cfc58c4fcd912427c3bf23933601d4ebcea34669163cb2e010006c07946.
Runtime logs: checks.log (test time and ordering vary), detail.log
(offline static and source tests only). Versions, input hashes, calls
and raw Capstone records included. No target execution or emulation.

## Evidence

Proof of change: start-local used a fixed detail test double. The new
src/node115-twap-advance/detail.rs connects packed-millis conversion,
metadata lookup, event append and start insertion. The existing tracker
API is unchanged. The 696-byte owner at 0x5a10870 calls 0x5182b60 at
0x5a109c2 with a result at stack +152 (event +8), order at +32 and
context from request +40. The order receives five request words and the
clamped timestamp, two zero words and counter one. Separate due and
event times, replacement, name ownership and failed insertion are tested.

ELF VA [0x5182b60,0x5183012) is a complete 1202-byte FDE, 264 decoded
instructions. Observed quotient by 10000 selects context +80 and
remainder indexes 32-byte records through context +8, bounded by +16.
Record +8/+16 supply name data and length. Byte +29 indexes 256
binary64 divisors at 0x91b7c0. Repeated multiplication matches every
entry. Directly rounding powers of ten would change 195 entries.

Missing group or row tests order +8 OR +48 at 0x5182cd3/0x5182d03.
Both zero permit an empty name and zero quantities. A nonzero +24
independently repeats lookup and requires decimals <= 6. The failure
slots resolve to unwrap_failed and subtraction overflow. Rust reports
these exits as errors before observable insertion. A zero +24 suppresses
the precision check. Price and value are inferred names for +24 and +56.

Result +0/+8 hold presence and conditional price divided by ten to
the power (6 minus decimals). +16 holds the owned name triple. +48 is
2. +56/+64 scale total and filled by the table, +72 divides value by
one million. +80 is duration in whole minutes after rounding milliseconds
through 0x64e1890 to the registered round helper at 0x63efe40. Nonfinite
results become zero, finite values saturate before unsigned division.
+88 copies milliseconds. +96 copies the user, +116..118 copy input
bytes 34,32,33. Unwritten bytes and absent price payload excluded.

## Limits

33 operand and reference mutations rejected. The independent Python
oracle uses target table bytes, signed rounding magnitude for positive
inputs and the observed multiply-high division. 8192 bitwise comparisons
include all decimal indices, half-millisecond boundaries, nonfinite
values and saturation. This is a static model with default binary64
rounding. No native layout, allocator, panic cleanup, whole-function
byte equality, dependency registration or gate claimed. Cargo.lock
unchanged. Next isolate the distinct 712-byte writer at 0x5182640.
