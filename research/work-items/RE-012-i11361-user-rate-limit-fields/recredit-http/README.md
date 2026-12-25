# RE-012 #11361 · Reservation when the payer receives the remainder

Linux x86-64 node #115, ELF VAs, action-dispatch / exchange / info-api.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cdfba2c6b71a8fdb4bce966d5a1c54339106ab74.

## Evidence

Change types: non-ui

Proof of change: [debit-http](../debit-http) stopped at the distribution
arguments. At 46000 with 500 held its second 91-unit purchase failed.
Replacing that hook with the target distributor and cash credit on an
empty main route list with payer 43 as remainder gives **two successes**.
This is conditional on fixture state. No claim that this is a live route.

Runtime logs: [recredit.log](recredit.log) records FDE bounds, visited
instructions with bytes, RELATIVE edges, per-attempt events, cash, tracker,
payload and exact response. PASS inputs are cash, held, successes, query.
The identical pointer from 0x44779ec and prior mutable debit lookup
selects the same 152-byte row. 0x4477b45 restores +72 before return to
0x55f5c2f. Tracker at exchange+0x1348 gains 56875 at +0x178 per purchase
(price 1.25). One touched key survives. Beneficiary 70 reaches 312
reserved and surplus 92. Payer surplus stays 18. At 45999 both attempts
fail with 53 and no tracker increment. Zero held also passes at 45500.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42,
rustc 1.95.0, cached offline Cargo dependencies.

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields/recredit-http
python3 -B "$p/recredit.py" | diff -u "$p/recredit.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Test results: 8/8 attempts, 4/4 exact optimized Rust projection and
locked release JSON comparisons using the prior dense-http harness.
Three single-byte mutations change amount source, addition and tracker
destination. Each fails its named check. No masks. Static interpretation
only. Keep previous Once, clock, drop, 232-byte allocation and equal
memcmp assumptions. This connects selection.rs DistributeWeightFee to
the main case in exchange/src/perp_distribution.rs by target call flow.
The Rust exchange method itself was not run.

## Results and limitations

The named DEX branch is outside the DEX 0 reservation fixture.
No new compiled windows, synchronized state or acceptance gate.
Next measure partial returns through weighted rows with distinct users.
