# RE-012 #11361 · Held funds and reserve weight

Risk, action-dispatch and info-api. Linux x86-64 #115 ELF VAs,
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2c686a8584e95fba0c34edef24e1a6d60bc01084.

## Evidence

Change types: non-ui

Proof of change: [reserve-http](../reserve-http) supplied RAX at
0x55f5bd9. This replay follows the indirect call at 0x55f5bd3 through
0x446bdd0, including both map probes and the margin fold. It connects
[RE-004](../../RE-004-node115-ntl-available-balance) to the action and
the subsequent read on one synthetic exchange.

Test results: 9/9 balances, action outcomes and exact Rust JSON bodies.
With payer 43 starting at 46000, held 500 allows 91 units for user 70
(surplus 1). Held 501 leaves 45499, error 0x35 and 90 used. Missing
held rows bracket the same threshold. Negative, minimum signed and
overheld inputs return zero. Three altered instructions are rejected.

Runtime logs: [margin.log](margin.log) contains input triples (signed
start, held or missing, expected), payer pointer, observed available,
arm events, payload and body, visited instruction bytes and enclosing
FDEs. Reader bytes are in [dense-http](../dense-http/reply.log).

## Reproduce

From repository root with cached locked dependencies, Python 3.12.3,
Capstone 5.0.7 and Rust/Cargo 1.95.0, static interpretation only.

```sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/margin-http
python3 -B "$d/margin.py" | diff -u "$d/margin.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Use the prior offline release info-api and optimized user_rate_limit.rs
probe without masks. At house+96 the 152-byte row selected by 0x4716be0
supplies +72 at 0x3beba23 for an empty position collection. The volume
fields at +80 onward remain populated. With the predicate 0x421a520
false, 0x47171f0 selects a separate 112-byte row at house+168. Its
+72 is subtracted after signed clamping. Names are inferred. Redirecting
either +72 to +64 or reversing the borrow condition changes RAX.

## Results and limitations

Assume initialized Once, flag zero and ordinary payer. Inherit prior
drop, clock, allocation and settlement models. No captured execution,
synchronization, new compiled window or gate. Next follow the debit
slot into the payer row and read availability again.
