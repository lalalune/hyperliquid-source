# RE-008 #3926 consensus absolute vote timestamp drift

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 4b12198eff4326f57284464c52f7b9061971591d. Independent MIT Rust.
This corrects the future-only interpretation in the parent packet.

## Reproduce

Repository root, offline, tool versions in trace.log and after.log.

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc/absolute-vote-drift
python3 "$p/trace.py" | diff - "$p/trace.log"
python3 "$p/../verify.py"
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

For before.log use only the first new test with the base voting.rs and
append --test vote_drift to the cargo command. Test logs omit build chatter.

## Evidence

Change types: non-ui
Test results: 42 tests passed. Replay detects seven single-bit instruction
changes and checks six signed deltas with the captured constants.
Proof of change: before.log records a vote for a block 3500000001 ns old.
The same test now rejects it and checks the vote round and deadline.
Runtime logs: before.log, after.log and trace.log. No captured execution.

ELF VAs and four FDE records in trace.log. The 12 bytes at block +0x110
used in the parent comparison are preserved by 0x2e33180..0x2e3319b.
The clone output starts at rsp+0x80. Two 256-byte memcpy calls move the
tail from rsp+0xb0 via rsp+0x548 to rsp+0x2b0. Thus rsp+0x190 becomes
rsp+0x390, the first argument at 0x2e0846a. The second is copied from
state+0xb9c. Slot 0x64e1278 resolves to 0x1567ba0, which calls the date
difference helper through 0x64e0fc0. The latter combines day, second
and fractional differences. For finite results the caller clears the
sign bit at 0x1567c04. The strict unsigned above branch after ucomisd
rejects magnitudes over 3.5 via cleanup before the 0x2e08523 store.

## Implementation and comparison

src/node115-consensus/src/voting.rs takes the unsigned absolute difference
before comparison. For ordinary integer nanoseconds the exact 3.5 boundary
is representable and the adjacent 1 ns steps exceed binary64 rounding
error there. Taking the difference first also avoids losing precision at
large epochs. Tests include midnight and u64::MAX. The past diagnostic is
inferred. Existing public future constants retain their names. No new
dependencies, compiled comparison, normalization masks or two-build claim.

## Results and limitations

The static arithmetic replay starts at normalized seconds and nanoseconds.
Packed calendar decoding, leap seconds, malformed dates and the full
provider path are outside the model. No window or gate requested. Next
check the ancestor traversal against the per-ancestor timestamp comparisons
at 0x2e07f02 and loop back at 0x2e07f57.
