# RE-010 #3924 claimRewards event construction

Action dispatch, Linux x86-64 #115, ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 88ec8bf5c1631f85ff8afeb80d82e33e9a90e519 modeled quantity and label
separately. src/node115-claim-rewards/event.rs joins them with recipient,
context and state into the claim record. Independent MIT Rust.

## Reproduce

Run at root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7, binutils
2.42 and rustc 1.95.0. See replay.py for two fresh offline release builds
of the existing RE-005 context crate, rustc -O with overflow checks and
probe inputs. Only independent code runs. tests.log replaces root with <repo>.

```sh
set -eo pipefail
p=research/work-items/RE-010-node115-claim-rewards-source
s=src/node115-claim-rewards
python3 -B $p/verify.py | diff $p/verification.json -
for x in account-credit event-quantity event-label event-record; do
  python3 -B $p/$x/replay.py | diff $p/$x/static.log -
done
for mode in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $mode; done
sha256sum -c $p/MANIFEST.sha256
```

## Evidence

static.log hashes four full FDEs and prints selected decoded ranges.
The handler saves rdx at rsp+40 then copies 16+4 bytes to a singleton
vector at 0x54e3443. It copies state+96..108 and compares the full
state dword at 0x54e348e. Only 1 calls 0x421dc00 with mode at +0x170a,
words +40 then +8 and zero. The alternative clears both 16-byte halves.
This happens before token bounds checking. The claim tag is 2^63+17,
followed by the owned label and quantity. Slot 0x64ebc18 leads to
0x51fb310. Relative to rsp+0x1c0 there, recipients begin at 0, the
176-byte payload at 24, context at 200 and state bytes at 232.
The next call at 0x51fb46e copies 248 bytes on the append path.
Rust field names and variant interpretation are inferred.

## Comparison and limits

Both builds agree on all 1,195 combinations of 239 RE-005 cases with
third word zero and five tags. The probe connects the actual Rust context
helper and validates defined contents with a fixed USDC reward of 1.25.
Swapping words changes 231 cases and narrowing the tag changes 239.
12 tests per profile include offsets and bounds ordering. Missing metadata
uses a local fault. The caller must provide coherent token projections.
No credit for padding, ABI, allocation, unwind, compiled bytes, relocations,
helper identity, runtime or whole ELF. No gate requested. Next trace the
disabled sink and conditional append in 0x51ca4e0.
