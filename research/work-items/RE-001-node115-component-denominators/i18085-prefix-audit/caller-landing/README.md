# RE-001 #18085 — Who releases the byte buffer on unwind?

Foundation and action-wire, static Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b333c579fe80f256ed23cd1d44d259174d8f6669. Only this packet changes.

## Reproduce

Repository root, Python 3.12.3 with assertions and Capstone 5.0.7.

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-component-denominators/i18085-prefix-audit
for part in buffer-landing caller-landing; do
  PYTHONPATH=tools python3 "$p/$part/check.py" | diff -u "$p/$part/raw.log" -
done
(cd "$p/caller-landing" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_catalogue_inventory_packets
PYTHONPATH=tools python3 "$p/census.py"
```

## Evidence

The wrapper replay ends at its own resume. The two caller FDEs at VAs
0x2024570 and 0x3a7d0d0 have identical relative cleanup routes. raw.log
records all 24 call-site rows per caller and the final 152 bytes each.
A prefix ending just after ret at +1029 omits 806 bytes including this
entire region and the second tag dispatch. These are dependency callers
of the visitors in the prefix audit, not new inventory rows.

| Table and tag | Call offset | Landing | Observed path before +1809 |
|---|---|---|---|
| Both 15 | 739, 1267 | 1728 | Drop Content at rsp+56 |
| First 14 | 775 | 1702 | Test word at rsp+96, deallocate via R14 if nonzero |
| Second 14 | 1297 | 1804 | Jump to +1806, save exception only |

All three paths call the map helper on rsp+128 then resume through
0x63f0a50. Secondary action-1 entries for +1736 and +1817 lead to
calls through 0x64df4c0 to 0x1680cab (registered panic_in_cleanup).
This supports delegated release in the wrapper. No actual throw assumed.

## Implementation and comparison

Replayed ../tag-dispatch and both full Rust caller comparisons from
../caller-branches (1614/1836 raw each, 1588/1588 outside 62 four-byte
masks). No rebuild. Replacing only the two-byte landing operand for
+775 in each LSDA redirects cleanup to +1804, skipping the release
test with identical code. +779 is covered and +780 outside the row.

## Results and limitations

Eight visitor calls and four secondary edges resolved. Twelve inventory
tests passed. Base registry census found 24137 exact and 1771 absent,
zero partial prefixes. No registration or gate proposed. Source exception
metadata remains unverified. Next compare the two map helpers and
identify their cleanup guard on normal and exceptional exits.
