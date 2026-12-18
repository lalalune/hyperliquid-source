# RE-004 #3913 · Which nested readers and date format does FeeTrial use?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f8fdf917c32e8835d3fcfecfe44920001253e3ec. Static analysis only.
This follows the 47 and 35 open references in the rate and date helpers
of [trial-reader](../RE-004-fees-trial-reader/). All 49 addresses already
have comparisons. No new window or gate credit.

## Evidence

ELF VAs, exclusive ends. The E8 instructions in 0x19f23f0 at 0x19f2664,
0x19f2bbb and 0x19f2c75 call the rate reader. The sites 0x19f2c18 and
0x19f30cd call the date reader. The names and field association are
inferred from the parent packet and the compiled Rust symbols.

| Reader | Extent | FDE | Raw equal | Placed | LSDA |
| --- | --- | --- | ---: | ---: | --- |
| FeeRateMapSerde | 0x17c4630..0x17c550e | 0x1085340 | 3631/3806 | 3806 | 48 B at 0x1a1e24 |
| Date | 0x17e3120..0x17e3a60 | 0x1085ad8 | 2232/2368 | 2368 | 52 B at 0x1a2838 |

Each reader uses 261 PC-relative entries in three groups at offsets
0, 900 and 972 in 0x49e228 and 0x4a5118 respectively. The GOT at
0x64e25f0 resolves to 0x344c690 for the array. Four sites reach the
f64 primitive reader 0x3423120 via 0x64e2228. Date uses 0x64e26c0
to reach 0x348c240. The three numeric dispatch tables have 33 entries
each. All 621 entries agree with compiler PC32 records and land on
decoded instructions in their respective bodies. The array and date
numeric readers each call twelve visitor methods. The f64 one only
calls unit and bool visitors and references five 16-byte constants.
The rate reader also calls the byte-sequence visitor 0x17fb170. The
length errors there and in its caller share Expected table 0x641ce68.
Six additional Expected tables serve the direct and numeric visitors.
Their RELATIVE entries at +24 select two sets of three formatters.
All six formatter bodies and their literal bytes are checked separately.

### Date table and negative control

The string call from 0x17e36d9 reaches 0x2ce1990..0x2ce1ae4.
Two PC32 references at +0xca and +0xd1 select the beginning and end of
192 bytes at 0x6405480. At +0xe0 the call field points to 0x1620be0
(parse_internal). The GOT at 0x64e1b48 resolves to 0x1627430
(to_naive_date). The error constructor is 0x18bdf30. Table slots
0x64054b8 and 0x6405500 both point to the hyphen at 0x46c5e8.

The locked chrono 0.4.38 build with serde alone gives identical unlinked
visit_str code but a different table. At offsets 0, 72 and 144 the
numeric tags read 2 versus 4. At 24, 96 and 168 the whitespace tags
read 1 versus 2. Enabling chrono/alloc brings in OwnedLiteral and
OwnedSpace in src/node115-base/vendor/chrono-0.4.38/src/format/mod.rs.
With that feature all 192 bytes and both relocations agree. This
supports the Item layout and year, month and day parse sequence.
Other features can imply alloc. The exact original feature set is unknown.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),
GNU nm, Python 3.12 and Capstone 5. The build uses the unchanged
trial-reader model.rs and entry.rs and locked token-info-writers harness
with serde 1.0.229, rmp-serde 1.3.0, jemalloc, -O, overflow checks,
16 CGUs and ThinLTO. It runs only the independent model tests.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-trial-nested
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate census.json with `python3 "$p/census.py" --write`.
The [records](census.json) include unlinked and target bytes, fields,
dispatch destinations, data, FDEs and unwind results. The [build](build.log)
checks defaults, malformed inputs, truncated prefixes, array width,
duplicate keys and leap years. The [comparison](offline.log) checks
two builds of the probe using cached locked dependencies.

## Implementation and limitations

Of 49 destination extents, zero are raw equal, 49 qualify after placement
and zero are unmatched. Three formatter symbols are each tested in two
target contexts, giving 46 distinct object symbols. The 11988/13177 raw
equal bytes and 13177 placed bytes describe these comparisons only.
Only four-byte ELF fields are placed with S + A - P, using 165 PC32,
95 PLT32 and 60 GOTPCREL records. The bindings are hypotheses from
discovery, selected by symbol and context at replay. CFI, personality,
LSDA, GOT and vtable checks are separate. Panic Location lines and
columns agree. Build paths and lengths differ, so only suffixes are
checked for file names. The verifier rejects 105416 single-bit changes,
320 wrong destinations including crossed tables, two shifted extents
per body, 21 data or unwind corruptions and 13 altered pointers.

No claim of complete dependency or fees identity. The caller scan is
limited to the FeeTrial parent. External boundary calls including the
chrono parser, error allocation, panic, cleanup and unwind routines
are bound by destination without recursive implementation closure.
Next compare 0x1620be0 and 0x1627430 under the same chrono features
and check which further tables depend on the Item layout.

## Related scalar rejection check

The focused rate error test initially failed at line 26, finding zero
0x36a54a0 records in fp-exchange.json. Commit 1b62bf633d moved this
FeeRateMap rejection to fees. The decoder placement in 0e99789b05
left the original hash under prior_candidate. The updated test keeps
the original hash and twin controls, derives the current 150 bytes from
the five bindings in RE-004-i3913-a-rate-error (place +87 and +109),
then places +43, +65 and +99 to compare the full target. Only the
test digest is refreshed. Reproduce from the repository root with

```sh
python3 -B research/work-items/RE-004-i3913-a-rate-error/verify.py --build
python3 -m pytest -q tests/test_fees_a_rate_error_115.py
```
