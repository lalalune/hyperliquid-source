# RE-012 #11361 · Ordered touches up to leaf capacity

Linux x86-64 #115, action-dispatch / exchange / info-api, ELF VAs.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3a7bba4712a706e2fc77b41b305f190bae871bce.

## Evidence

Change types: non-ui

Proof of change: [first-touch-http](../first-touch-http/) reached the
append path. This replay places nine unrelated keys around payer 43 and
beneficiary 70. Both have existing cash rows. The debit and credit
searches (0x447dca6 and 0x4477a86) each encounter a greater key.
Both use 0x3709013 to enter the FDE at 0x3506430. With lengths 9 and
10 the comparison against 11 at 0x3506451 permits in-place insertion.

Runtime logs: [shift.log](shift.log) includes visited instructions, FDE
bounds, relocation for memmove, ordered key suffixes and cumulative
(source offset, destination offset, bytes) triples relative to the leaf.
0x3506468..0x3506496 computes 20 times the suffix length for slot
0x64df568. The debit moves seven entries from +48 to +68, the credit
moves four from +128 to +148. The second shift ends exactly at +228
exclusive. All eleven keys survive subsequent successful lookups without
another shift. An initial refusal preserves all nine keys and unused bytes.

## Implementation and comparison

Test results: 16/16 reserve attempts with both ring layouts, 8/8 exact
Rust JSON bodies including payer and beneficiary, same threshold as
[split-http](../split-http/). Corrupting the length multiplier, next
index or destination scale failed the imported-call argument checks.
No masks. The interpreter models memcmp by unsigned byte order and
memmove by snapshotting the source before writing overlapping bytes.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42,
rustc and Cargo 1.95.0 with cached offline release dependencies.

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields/shift-http
python3 -B "$p/shift.py" | diff -u "$p/shift.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Static interpretation with split-http's clock, Once, drop and Rust
projection assumptions. No new compiled window, synchronization result
or acceptance gate. The full leaf is only queried after reaching eleven.
Next trace insertion of a distinct twelfth key through the split and
verify subsequent searches across the promoted separator.
