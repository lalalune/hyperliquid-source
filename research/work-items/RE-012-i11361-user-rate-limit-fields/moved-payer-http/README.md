# RE-012 #11361 · Does self credit find a relocated payer?

Linux x86-64 node #115, action-dispatch, risk and info-api.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference revision 59dc4a8f7bc5812c1d0df014feac2625c68e77b5.

## Evidence

Change types: non-ui

Proof of change: [internal-hit-http](../internal-hit-http) grew the
tree on debit. Here an order-preserving relabeling makes payer 43 the
old leaf pivot and recipient 70 the only missing account. The complete
inorder walks verify 479 and 480 distinct keys on either side of growth.

* Debit finds 43 in leaf slot 6. ELF VA 0x447dcc6 in
  [0x447db40,0x447df3c) branches to 0x447dd48 without insertion.
* Credit 70 misses and calls 0x3708fc0 at 0x4477b23, reaching
  0x3506430 at 0x3709013. At 0x3709018, before the count increment,
  43 occupies internal slot 4 at offset 1024 and 70 occupies leaf
  slot 1 at offset 512 relative to the original leaf.
* Both self payments (11375 and 28438) search again and take
  0x4477aa6 to 0x4477b28 in [0x4477930,0x4477cf4) at that internal
  key. A second successful debit also stops there. No fifth allocation.

Runtime logs: [moved.log](moved.log) records FDEs, visited bytes,
comparisons (key, relative node, slot), transfer spans, balances,
payloads and JSON. True denotes debit in the path records.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, readelf 2.42 and
rustc/Cargo 1.95.0. Same locked offline release info-api projection
and optimized hl-node reader as the linked experiment.

~~~sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/moved-payer-http
python3 -B "$d/moved.py" | diff -u "$d/moved.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Test results: 8/8 exact Rust JSON comparisons across 16 attempts
including six refusals. Redirecting either equality jump into child
selection fails the actual key check. Initially the observer rejected
legitimate descent at slot 4 before promotion. Its old key differs,
so the observer now checks all 20 bytes at the time of descent.

## Results and limitations

Synthetic static paths only. Tree roles inferred. Clock, Once, drop,
allocation, comparison and copying modeled. No captured execution,
synchronized state, compiled windows, masks, registry or gate claim.
Next test whether credit can split the payer's leaf while leaving the
payer in the new sibling and changing its slot before self payment.
