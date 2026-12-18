# RE-010 #3925 | Joint VaultRelationship and Parent pretty JSON writers

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 7ca3c8429b. Static comparison only. Can one build produce the
two previously separate object bodies, preserve the call between them
and place both across all three regions?

## Reproduce

Run from the checkout root with fresh output directories, rustc 1.95.0
(59807616e), Linux x86-64, Python 3.12, Capstone 5 and pyelftools 0.33.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-relationship-pair
for d in "$p" research/work-items/RE-002-node115-trading-state-encoders; do
  (cd "$d" && sha256sum -c MANIFEST.sha256)
done
for out in work/pair1 work/pair2; do bash "$p/build.sh" "$out"; done
python3 "$p/check.py" work/pair1 work/pair2 >work/pair.log
cmp "$p/offline.log" work/pair.log
python3 -m pytest -q tests/test_p12_trading_state_rematch_115.py tests/test_p01_relationship_pretty_json_115.py
```

The MIT trading-state-encoders harness, its Cargo.lock and
harness/l/src/trackers.rs supply the independent serde derive. ThinLTO,
16 CGUs, release, overflow checks, offline, saved objects. Neither ELF
is executed. Two builds agree on the linked ELF digest, object bodies,
relocations, frames and direct helper inputs. Across checkouts the
saved record comparison elides compiler symbol hash suffixes while
preserving binding groups. The saved object.bin holds outer then
content once. placed.bin follows the table in pairs. The earlier p12
and p01 bodies must each equal their new unplaced object in full.

## Evidence

ELF VAs, exclusive ends. The exact STT_FUNC sizes are 1520 and 607.
The 36 and 16 four-byte PC32, PLT32 and GOTPCREL fields are the only
masks in the initial search. Each yields exactly the three listed hits.
The placed comparison has no masks. The target .text FDEs agree with
the source sizes. The 24-byte CIE and 76-byte FDE match for every
copy after recomputing the CIE back-reference and PC-relative start.
None has an LSDA.

| Outer | Content | Outer call site in field writer | Content collector | Equal before / after |
|---|---|---|---|---|
|0x28bb8a0..0x28bbe90|0x2868d80..0x2868fdf|0x293ae2a|0x2556d50|1919 / 2127|
|0x44a8150..0x44a8740|0x444c4b0..0x444c70f|0x44f47ba|0x463bf30|1926 / 2127|
|0x4d800c0..0x4d806b0|0x4d63610..0x4d6386f|0x4e0affa|0x5015930|1942 / 2127|

### Placement assumptions and controls

These hypotheses follow inspection of #115. The replay blanks the six
bodies together before collecting external references. The pairing of
outer and inner FDEs is a regional layout hypothesis. The 976-byte Vault
writer reaches the 201-byte relationship field writer, whose direct
call at +90 gives the outer address. Its key, reserve and error edges
supply common bindings. Of the two 322-byte writers with the same
key and subsequent calls, choose the one other than the Vault name
writer. An adjacent pretty writer supplies newline, extend, memcpy and
overflow references. Each 798-byte MessagePack peer supplies type,
data, childAddresses and the three variant strings. Relative dynamic
relocations pointing at those strings identify three 40-byte records
per region. Both ELFs have the two pointer fields, lengths, discriminant
and zero padding, and resolve the same enum and variant names.
The observed reference order is child, normal, parent. records.json
stores witnesses, slot destinations, trial hashes and helper results.

For each 1085-byte collector with the regional address, memcpy and
reserve edges, link the rebuilt content using that candidate. Three
per region survive this filter. Only the full unmasked comparison
selects the collector. This choice uses target equality. It is not
an independent prediction. All other operands use the references and
hypotheses above, including the call at outer +713 to content. Emit
destination minus field VA minus four at each zero object field.
Swapping child and normal or choosing either alternate collector still
passes masking but fails raw comparison. Single-bit corruption at all
5757 non-field bytes, 156 wrong destinations, shifted masks, shifted
starts and truncation are rejected. Each final body occurs once.

### Results and limitations

5787 to 6381 raw-equal bytes (+594), six existing disjoint windows.
No additional interval, dependency or gate credit. Of 15 direct
helper comparisons outside the pair, nine match under their own masks.
serialize_entry is 307 vs 322 and collect_seq is 1431 vs 1085 in all
three regions. The collector destinations already have separate
comparisons. Their transitive calls, provider code at GOT targets,
original layout and full vaults denominator remain open. Next isolate
the 322-byte tagged value entry and its 552-byte string callee.

Use --write to emit the three outputs and --register to replace the
six candidates in their existing shards via vaults_registry_i3925,
then make catalogue. Registration initially blocked the p12 replay at
test_windows_are_the_records (five other p12/p01 tests passed). It
required the active source of all 71 rows to remain bodies.bin. The
test now checks the preserved original path, offset and hash and also
requires each placement to preserve identity and match the full ELF
body. Both original packets remain unchanged.
