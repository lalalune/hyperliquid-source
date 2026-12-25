# RE-001 #18085 — Which field tags expose the visitor suffixes?

Static observation across foundation and action-wire. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 761d98f124f6788980a210dc5dcf31410b3f7c52. Only this packet changes.

## Reproduce

From repository root with Python 3.12.3, assertions enabled, Capstone 5.0.7.

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-component-denominators/i18085-prefix-audit
PYTHONPATH=tools python3 "$p/tag-dispatch/check.py" | diff -u "$p/tag-dispatch/raw.log" -
(cd "$p/tag-dispatch" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=tools python3 "$p/census.py"
python3 -m unittest tests.test_catalogue_inventory_packets
```

## Evidence

Caller FDE VAs 0x2024570 and 0x3a7d0d0 each span 1836 bytes.
Their respective signed dword tables at 0x5dc134/0x5dc170 and
0x7a98cc/0x7a9908 have identical relative destinations across copies.
All 60 entries checked from table base to decoded instruction boundary.
At [rbp] and [rbp+64] tag 22 diverts before the unsigned tag minus one
test. Zero wraps above 14. Tags 1 through 15 index the tables.
These are internal bytes, with no inference about external wire tags.

| Tag | First table (offset from caller) | Second table |
|---|---|---|
| 12 | +822 inline time check | +1401 string |
| 13 | +690 inline time check | +1248 string |
| 14 | +749 byte visitor | +1277 helper |
| 15 | +733 byte visitor | +1261 byte visitor |

Both inline comparisons require length four and the same four literal
bytes as the string visitors. Their mismatch calls resolve to 0x2cf1270
or 0x45a8ef0 respectively. Direct byte routes enter 0x2888920 or
0x445c310 where the 52-byte prefix loses all mismatch handling.
See ../byte-visitor for that probe and ../caller-branches for the result test.

## Implementation and comparison

Replays both existing compiled Rust comparisons (1614/1836 raw and
1588/1588 outside 62 four-byte masks each). No rebuild. Redirecting
each masked table displacement to its neighbor preserves equality
and all instruction boundaries but changes all four visitor routes.
Raising the bound to admit tag 16 fails comparison in all four cases.

## Results and limitations

Previously the call destinations alone left selector values unresolved.
No registration or gate proposed. Base census found 24136 exact and
1772 absent among 25908 eligible intervals, no partial prefixes.
Doctor, reproduction and 12 inventory tests passed. No execution or
whole-program reachability claim. Next resolve the second tag 14
helper and whether a return-ending prefix omits an active landing pad.
