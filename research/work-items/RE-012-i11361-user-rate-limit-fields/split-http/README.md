# RE-012 #11361 · Weighted fee recipients and the next userRateLimit response

Linux x86-64 #115, action-dispatch / exchange / info-api, ELF VAs.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base abb262eece7b619b22a351656169941089c1efa4.

## Evidence

Change types: non-ui

Proof of change: [recredit-http](../recredit-http) tested a single
remainder. Here each successful arm 66 purchase distributes 45500
to two existing cash rows across three calls. The beneficiary is
also a fee recipient. The tracker ring has capacity four, length two
and head zero or three. The latter crosses the allocation boundary
by switching slices at 0x4479774. The order survives wrapping.

Runtime logs: [split.log](split.log) contains visited bytes inside
the recorded FDEs, call resolutions, both attempts per fixture and
arm 22 comparisons. PASS fields give starting funds, held, successes,
query suffix, ring head, payload, steps and body.

0x44797dc uses the original amount twice. At 1/8 the payment to
70 truncates from 5687.5 to 5687. At 1/4 the payment to 43 is
11375. After 0x4479835 the remainder call at 0x44798d3 sends 28438
to 43. The mutable pointers at 0x44779f1 resolve to the existing
rows. After each success cash falls by 5687 for 43 and rises by
5687 for 70. Tracker value rises by 56875 at price 1.25.

## Implementation and comparison

Test results: 16/16 attempts and 8/8 byte-exact Rust JSON comparisons.
With 500 held, 45999 fails twice. Starting at 51686 leaves 45499
available for attempt two, error 53, beneficiary surplus 1. At 51687
the second attempt reads 45500 and succeeds, surplus 92. Payer
surplus remains 18. This establishes a conditional threshold for the
specified routes only. Head source, rate offset and remainder subtraction
mutations each fail a recipient or payment check.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
GNU readelf 2.42, rustc 1.95.0 and cached offline Cargo dependencies.

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields/split-http
python3 -B "$p/split.py" | diff -u "$p/split.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Static interpretation with prior dense-http optimized projection and
locked release Rust writer. No normalization. Compare to the ordered
route model in [perp-distribution](../../RE-010-node115-exchange-perp-distribution/).
No independent build of that exchange method here. Preseeded touched
leaf with keys 43 and 70, imported memcmp modeled for equality and
greater only. Prior Once, clock and drop assumptions remain. No new
compiled-window registration, live configuration, synchronization
or gate claim. Next trace insertion for a previously untouched payee
and verify the leaf order on a subsequent debit.
