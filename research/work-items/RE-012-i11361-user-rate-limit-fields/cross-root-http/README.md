# RE-012 #11361 · Debit and credit split across a newly raised root

Linux x86-64 node #115, action-dispatch, risk and info-api.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d1dbdcd9904fe9ed9bf99d8c71de1db9e3d275c4.

## Evidence

Change types: non-ui

Proof of change: [cascade-http](../cascade-http) found the recipient
already present. [parent-shift-http](../parent-shift-http) had space
in both parent and recipient leaf. Here two absent accounts require
two splits within one settlement. The first creates a new root and
the second must use the newly relocated child.

Runtime logs: [cross.log](cross.log) includes visited ELF VA bytes,
readelf FDEs and relocations, tree snapshots, transfers (source and
destination relative to the original leaf, byte length), every
comparison (account, relative node, index), balances and JSON.

The call at 0x3709013 in [0x3708fc0,0x37090d5) enters
[0x3506430,0x3506dca). At each return to 0x3709018 the tree contents
already include the new key. Counts remain 83 then 84 until the
increment at 0x3709089. The parent length test at 0x35066cc takes
different branches on the two calls.

* Inserting 43 promotes 36 at position four. Copying 120 separator
  bytes and 56 edge bytes moves the full recipient leaf under the
  right internal sibling. The new root holds 60.
* Searching for 70 descends right then left. Its insertion promotes
  67 into that sibling. The shift at 0x3506b60 moves six pointers
  (48 bytes). The resulting 85 keys persist on the second attempt.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42,
rustc and Cargo 1.95.0 with cached locked dependencies. From repo root

~~~sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/cross-root-http
python3 -B "$d/cross.py" | diff -u "$d/cross.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Test results: 16 attempts, 8/8 exact optimized Rust userRateLimit
bodies using the [growth](../root-growth-http) probe. Cash 45999
with 500 held leaves all nodes unchanged. At 51686 one debit succeeds,
at 51687 both succeed. Recipient surplus is 1 then 92. The second
success needs no allocation. Both route ring heads agree.
Changing 0x3506731 breaks allocation size. Moving the ordinal store
at 0x3506845 to offset 226 damages the full leaf's last key before
the backlink check. Halving the stride at 0x3506b59 breaks copy length.

## Results and limitations

Static interpretation with modeled allocation, comparison, copy,
clock, Once and cleanup. Tree roles inferred from offsets and access.
Only visited paths and synthetic state. No captured execution, compiled
window, normalization, registry or gate claim. Next check propagation
into an existing grandparent with room for the raised key.
