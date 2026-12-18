# RE-012 #3921 · How maxMarketOrderNtls builds its four rows

Component info-api, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout e1a34f428e. Linked ELF VAs, exclusive ends. Static only.

## Result

The [earlier constructor](../RE-015-i3921-info-api-market-constructor-115/README.md)
matched 98 bytes after placement with an explicit iterator layout and left
the collector open. Neither window was registered there. [rows.rs](rows.rs)
uses a copied slice chained with a one-element array. ThinLTO with the
existing locked allocator harness produces both matches from the same build.

| FDE | Raw equal | Fields | Placed equal | Same-size single-start FDEs matching outside fields |
|---|---:|---:|---:|---:|
| 0x2f16100..0x2f16162 | 86/98 | 3 | 98/98 | 1/115 |
| 0x2ee6460..0x2ee6794 | 738/820 | 21 | 820/820 | 1/21 |

The two selected bodies total 824 raw-equal bytes and 918 placed bytes.
Neither is completely raw-equal. The same objects also supply the reserve
and grow helpers at 0x2ef3770 and 0x2ef3680, with 142 and 233 placed bytes.
No duplicate credit for helper bodies or the earlier constructor.

## Evidence

* At 0x29763d4 inside the FDE starting at 0x29738e0 a RIP-relative
  call uses 0x64e6d80. Its RELATIVE addend is 0x2f16100. At 0x2f16128
  the constructor loads 500000000000. The two PC32 references at +58
  and +70 name the same 48-byte object, with addends -4 and 44, giving
  pointers to 0x644428 and 0x644458. All bytes including padding match.
  The call at 0x2f16154 selects the rebuilt collector symbol.
* The collector checks the optional head pointer and tail state at
  0x2ee647b and 0x2ee6480. With both present it combines head span
  divided by 16 with tail end minus start. Overflow goes to 0x2ee649d.
  Zero allocation size yields a dangling pointer of 8 at 0x2ee6526.
  The second size check reaches reserve via 0x2ee6742 if needed.
  The paired loop at 0x2ee6610 converts unsigned words to double and
  divides by 1000000. An odd last head row uses 0x2ee6687, then the
  optional tail uses 0x2ee66df. On the observed three plus one rows,
  these paths produce keys 25, 20, 10, 1 and amounts 30000000,
  5000000, 2000000, 500000. This agrees with the constant projection
  in src/info-api/src/response.rs. No runtime execution was used.
* All three references to each conversion constant at 0x451210,
  0x450170 and 0x4599a0 agree. The two capacity overflow sites use
  the same 17-byte message at 0x64257c, distinct Location records at
  0x64613d8 and 0x64613f0, and panic slot 0x64df6b8. The checker
  compares both source paths, full records and RELATIVE addends.
  It also checks the allocator slots and unwind PLT import. Constructor
  and collector CFI match exactly. The constructor has no LSDA.
  Collector call-site entries agree, including the cleanup at +783.

## Implementation and controls

[census.json](census.json) records full original and unlinked bytes, symbol
edges, data, unwind records, offsets and placed buffers. [bodies.bin](bodies.bin)
contains the two unplaced compiler bodies. The compiler fields start at zero.
Placement uses destination plus RELA addend minus field VA. GOTPCREL targets
the slot. The destinations use target evidence. Only the uniqueness scan
ignores the four bytes of each relocation. Moving each destination by one
or changing the first opcode fails the comparison.

One changed build increments the first amount and tail by one and changes
the divisor to 100000. The first table differs at +8, the constructor at
+42 and the divisor pool changes. The collector instructions stay identical,
so code comparison alone would miss the scale change.

## Reproduce

From repository root, two clean output directories. See [offline.log](offline.log)
for tool versions, hashes and both replays. Initial capture adds `--write`
to the first census. The build script uses at most five Cargo jobs, locked
offline dependencies and rustc 1.95.0 with overflow checks enabled.

```bash
set -e
p=research/work-items/RE-012-info-market-ntls-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i22N work/i22P; do
  bash "$p/build.sh" "$d"
  (cd "$d" && sha256sum --quiet -c ntls.sha256)
  python3 -B "$p/census.py" "$d"
done
diff work/i22{N,P}/ntls.sha256
```

Iterator types and original build flags remain inferred. The broader
dispatcher, allocator and panic bodies, CIE and personality, vtables,
whole data placement and integrated wire behavior remain open. No gate
change. Next compare the reply serializer at 0x2eb1920.
