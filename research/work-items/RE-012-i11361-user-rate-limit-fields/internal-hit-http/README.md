# RE-012 #11361 · Credit to the divider raised by debit

Linux x86-64 node #115, action-dispatch, risk and info-api.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference revision 06c2f44748331e8d9949a20454a9f90b9587dfbe.

## Evidence

Change types: non-ui

Proof of change: [full-grandparent-http](../full-grandparent-http)
missed on recipient 70 and grew from 479 to 481 entries. Shift all
synthetic suffixes at or above 60 by ten, preserving order and debit
rank. Now 70 starts at internal offset 1024 slot 4. Debit 43 calls
0x3708fc0 at 0x447dd43 and 0x3506430 at 0x3709013. Its return
snapshot places 70 at offset 2048 slot 0 below the new root.
Offsets are relative to the original debit leaf.

In ELF VA [0x4477930,0x4477cf4), credit compares 20 bytes at
0x4477a86. Equality takes 0x4477aa6 directly to 0x4477b28,
skipping child selection at 0x4477ac9 and insertion at 0x4477b23.
The add at 0x4477b3c still credits 5687 each successful round.
Repeated debit and both self credits hit leaf offset 512 slot 1.
Refusal before any settlement keeps 479 entries and no allocations.

Runtime logs: [hit.log](hit.log) contains FDEs, visited bytes, slots,
copies, balances, payloads and JSON. Path booleans identify debit
(true) or credit (false). Search triples give key, node offset, slot.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, readelf 2.42,
rustc/Cargo 1.95.0. Inherits the locked offline release info-api
probe and optimized hl-node reader from the parent experiment.

~~~sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/internal-hit-http
python3 -B "$d/hit.py" | diff -u "$d/hit.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Test results: 8/8 exact Rust JSON bodies, 16 attempts, 10 paid.
Four allocations on first success, 480 unique entries thereafter.
Redirecting the equality jump into descent and corrupting root height
are rejected independently. Every active key, link, ordinal and search
slot is checked against the synthetic plans.

## Results and limitations

Static interpretation only. Tree roles inferred. Allocation, transfers,
comparison, clock, Once and drop modeled. No captured execution,
synchronized state, compiled byte comparison, normalization, registry
or gate claim. Next reverse which operation causes growth and test
whether a previously found debit key moves before self credit.
