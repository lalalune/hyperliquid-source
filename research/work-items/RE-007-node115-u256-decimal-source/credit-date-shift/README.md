# RE-004 #3908 asset credit date guard

Assets on Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 84bd54451204ea91dd20e135785a7d53aaa39aae required a caller-supplied
date decision. Independent MIT Rust in src/node115-u256-decimal-scale/src/lib.rs
now supplies shift_credit_date and connects it to the deque path in
drain_dated_credits. No new dependencies or lock changes.

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) contains the complete 556-byte
FDE disassembly at ELF VA [16290d0,16292fc), relocation and table bytes.
Calls at 2c73afa, 5488526 and 548b666 use RIP-relative slot 64e0aa0
(R_X86_64_RELATIVE addend 16290d0) and test EAX. See sibling
dated-credit-drain for the failure and pending-store order. Text file
offsets subtract 0x1000, both table offsets equal their VAs.

At 16290d3 the helper extracts a 9-bit ordinal above four low bits.
Same-year shifts preserve year and flags. The slow path at 1629106
sign-extends the year by arithmetic shift and splits it into 400-year
cycles. It adds the byte at 46bcaa plus 365 times the year remainder
to ordinal minus one before checked addition. At 162917f it reduces
by 146097 days. At 1629259 the biased unsigned check admits years
-262143 through 262142. Repacking uses 46be3b and rejects invalid
ordinals. The inferred Gregorian arithmetic in Rust computes leap
counts and weekday flags directly. The independent reference instead
binary-searches the 401 target year boundaries and indexes 400 flags.

Test results: 438408 matches per build including each day in one cycle
shifted by -146097, -1 and +1, plus 117 boundary probes. 30 refusals.
Flipping bit zero of year zero's flag in the reference changes 1117
results. The integrated guard refuses underflow below threshold without
taking pending, then accepts an exact lower-bound shift and drains two.
The preceding drain replay remained identical and five crate tests passed.

Runtime logs: [static export and comparison](offline.log), [Cargo summary](tests.log).
No captured execution. The shared catalogue check on the preceding tree
failed in tools/byte_progress.py:189 with Overlapping/out-of-bounds
relocation field. Neither change edits that registry.

## Reproduce

From repo root, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42,
rustc 1.95.0 edition 2024 at optimization 0 and 3.

~~~sh
d=research/work-items/RE-007-node115-u256-decimal-source
for n in dated-credit-drain credit-date-shift; do
  python3 "$d/$n/replay.py" | diff -u "$d/$n/offline.log" -
done
cargo test --offline --locked --manifest-path src/node115-u256-decimal-scale/Cargo.toml
~~~

Only valid input date words are in scope. No malformed-date panic,
compiled identity, mask, registration or gate claim. The next question
is how the tree-backed path selects its last date and removes entries.
