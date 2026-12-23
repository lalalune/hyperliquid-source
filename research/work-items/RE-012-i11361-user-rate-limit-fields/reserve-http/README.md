# RE-012 #11361 · Reserve beneficiary to userRateLimit JSON

Action-dispatch and info-api, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c093b07368839c15d79fb3c04d58b90f5377bc3a. Static ELF VA observation
on synthetic state only. Payer and beneficiary are inferred roles.

## Evidence

Change types: non-ui

Proof of change: [usage-alias](../usage-alias) compared lookup pointers.
[Dense HTTP](../dense-http) supplied precomputed counters. This replay
runs arm 66 at 0x58c23a0 before the ready projection on the very same
memory. The call at 0x58c23ca reaches 0x55f5af0. A zero tail flag picks
signer 43, otherwise the lookup takes the next 20 bytes at payload +9.
The balance and debit arguments still identify 43. Both settlement calls
receive 500 times the amount. The add at 0x55f5c34 and store at 0x55f5c47
use the unscaled amount and the selected row +40 with u64 saturation.
The projection reads the resulting row through 0x2a8a600.

Test results: 14/14 arm results, event sequences and byte-exact JSON
bodies. Reserving 12 for suffix 50 produces surplus 12 while 43 retains
surplus 18. Suffix 70 starts with 90 used. Reserving 90 reaches equality.
Reserving 91 produces surplus 1 with balance 45500, or leaves 90 used
with balance 45499 (error 0x35). Missing suffix 90 gives error 0x36
before balance and reads as default. Also covers zero, saturated reserve,
outer bound, product overflow and adjacent costs across the inner bound
(error 0x154). Only active error tags checked.

Runtime logs: [reserve.log](reserve.log) records each input tuple
(beneficiary, amount, balance, error or zero, query, expected reserve),
events 0/1/2 in slot order, step counts, payload, HTTP status, type,
body, source hashes, writer FDEs and visited bytes. Reader and HTTP
disassembly in [reply.log](../dense-http/reply.log). Three one-byte
controls invert key selection or redirect the add or store to charged.
The initial add control on suffix 50 was insensitive because both words
were 155. All three change the body for suffix 70 (220 versus 130).

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, Cargo/rustc 1.95.0
with cached locked dependencies. No captured program executed.

```sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/reserve-http
python3 -B "$d/reserve.py" | diff -u "$d/reserve.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Reuse the dense-http fixture prefix, replacing the Rust inputs with
logical volumes, charges and explicit expected post-action reserves.
Suffix 55 starts two below u64 maximum. The ready-json probe builds
info-api offline locked release and compiles user_rate_limit.rs with
rustc -O. Compare without masks. The interpreted handler receives a
zero-filled stack for inactive error bytes. Temporary drops are no-ops.
Balance is injected and both settlement slots check arguments only.
Inherited ready clock, allocation, lock and cleanup models remain.

## Results and limitations

No settlement effects, full dispatch, Rust reservation execution,
synchronization, linked build comparison, registry window or gate claimed.
Next resolve the balance slot 0x64e5078 to test whether the observed
threshold follows from clearinghouse state without the balance hook.
