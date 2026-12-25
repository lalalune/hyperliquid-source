# RE-012 #11361 · Repeat reservation against the debited payer

Action-dispatch, risk and info-api. Linux x86-64 #115 ELF VAs,
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 985508e319bae7e0e895ab25cdb7aa0582d176f1.

## Evidence

Change types: non-ui

Proof of change: [margin-http](../margin-http) observed debit arguments
only. This experiment replaces that hook with the target path from
0x55f5c11 via slot 0x64e7170 into 0x447db40. Two calls share memory
before a single userRateLimit query. Payer 43 and beneficiary 70 differ.

Test results: 12/12 action outcomes and post-action row checks, 6/6
exact Rust bodies. With 500 held, starting funds 45999, 46000, 91499
and 91500 yield zero, one, one and two purchases of 91 respectively.
The second attempt reads the reduced available amount. Two successes
leave 500 in the payer row, 312 reserved against 220 charged for the
recipient and surplus 92. Querying the payer still yields surplus 18.
Also checked zero held. Reversing subtraction, redirecting its store,
moving the tree count or shifting the key tail each fails its own check.

Runtime logs: [debit.log](debit.log) includes slot bindings, inputs,
per-attempt error and event sequence, funds after debit, allocation
and comparison history, payload, body, FDEs and visited bytes.
PASS tuples give initial funds, held, success count and query suffix.
Reader trace in [dense-http](../dense-http/reply.log).

## Reproduce

Repository root, cached offline Cargo dependencies, Python 3.12.3,
Capstone 5.0.7, GNU readelf 2.42 and Cargo/rustc 1.95.0.

```sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/debit-http
python3 -B "$d/debit.py" | diff -u "$d/debit.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

The target mutable lookup through 0x4717ed0 returns the exact 152-byte
row previously selected by 0x4716be0. The subtraction at 0x447dd5f
and store at 0x447dd6d change only +72..+79 within that row. For the
initially empty tree at house+0x128, 0x3708fc0 installs the 20-byte
payer at leaf+8 and increments the count. The second successful debit
matches it at 0x447dca6 and skips insertion. Tree purpose remains
inferred. An initial neighbor check sampled memory before fixture setup
and failed. The replay snapshots after setup and before the first action.

Use the prior optimized Rust projection and locked release info-api
probe without masks. Model the 232-byte allocation and imported memcmp
for verified equal keys only. Static interpretation with no captured
execution. Preserve prior Once, drop, clock and HTTP assumptions.

## Results and limitations

The other settlement call at 0x55f5c29 still checks arguments only.
No claim for positions, missing payer insertion, general tree operations,
synchronization, new compiled windows or gates. Next trace 0x4479590
and determine which destination receives the cost.
