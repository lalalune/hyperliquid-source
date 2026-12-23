# RE-010 #3924 claimRewards event quantity

Action-dispatch on Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b7ea1963d4d23c489f9770ad7a315e2ce60c8ac5 stopped at the account
store. src/node115-claim-rewards/lib.rs now computes the binary64 value
at event payload offset 32 from the original writer pair.

## Reproduce

From project root using rustc 1.95.0, Python 3.12.3 and Capstone 5.0.7.
Only the independent Rust and offline checks run.

```sh
s=src/node115-claim-rewards
d=research/work-items/RE-010-node115-claim-rewards-source
p=$d/event-quantity
python3 -B $d/verify.py | diff $d/verification.json -
python3 -B $d/account-credit/replay.py | diff $d/account-credit/static.log -
python3 -B $p/replay.py | diff $p/static.log -
for mode in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $mode; done
sha256sum -c $d/MANIFEST.sha256
```

## Evidence

static.log shows linked ELF VAs in the 0x54e3030 FDE reached from
0x550b25c and 0x55fb3e7 (account-credit replay). The second pair word
saved at rsp+24 is reloaded at 0x54e3517. The metadata bounds branch
at 0x54e34d4 precedes a stride 344 byte +73 lookup. Every possible
byte selects one of 256 doubles at 0x7cab68. The two packed lanes use
biases 2^52 and 2^84 to convert unsigned halves before addition and
division. The store at rsp+192 precedes the call with r8 = rsp+160.
Event and quantity are inferred names.

## Implementation and comparison

The optimized independent driver contains the entire 2048-byte table
once, raw equal without masking in two replays. Sequential binary64
multiplication reconstructs every entry. All 7680 outputs matched the
lane model bitwise. Single rounding of exact integer powers differed
5409 times and reciprocal multiplication differed 838 times. tests.log
covers eight tests per profile including zero credit and missing metadata.

## Results and limitations

Candidate shared data only at [0x7cab68,0x7cb368). No new code window
or gate. Missing metadata returns a local fault. No allocation, unwind,
sink behavior, linked code identity or whole ELF claim. Next resolve
the 24-byte label at payload +8 produced by 0x421b2e0.
