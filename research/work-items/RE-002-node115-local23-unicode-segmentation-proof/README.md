# RE-002 #3929 · Which grapheme predicate gates #115 demangler escapes?

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
Base revision `2dcdda41af4ee4f4c55ef76c163a98081b025f36`

The demangler's grapheme test differs from both vendored
`unicode-segmentation` classifiers. In particular, U+1F3FB through U+1F3FF
reach the next printability test. Substituting either release's
`GC_Extend` membership would instead select the Unicode escape path
immediately. This identifies a control-flow difference even without assuming
what printability returns.

## Evidence

- Change types: non-ui
- Test results: Static replay on macOS arm64 with Python 3.12.14, commands below.
  Both source comparisons and the single-byte corruption control passed.
- Proof of change: [verify.py](verify.py) connects two consumers to a single
  relocated predicate and computes complete category differences.
- Runtime logs: [offline.log](offline.log) contains the raw branch window,
  body digests, all differing scalars and the negative control. No node execution.

From repository root, using Python's standard library only

```sh
P=research/work-items/RE-002-node115-local23-unicode-segmentation-proof
python3 -B research/work-items/RE-002-node115-local23-unicode-segmentation-proof/verify.py >work/recheck
diff -u "$P/offline.log" work/recheck
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

### Observed binding

All addresses are ELF VAs. Existing source matches in
`research/catalogue/byte-coverage.json` identify the demangler
`print_quoted_escaped_chars` at 0x5c488e8 and core
`grapheme_extend::lookup_slow` at 0x1682bf0. The earlier
RE-002-node115-unicode-tables-source packet matched core data. Here the
new test is which scalars take the linked consumer branch relative to
the two segmentation tables. Replay hashes the original ELF and three
unmasked bodies directly, without using catalogue difference fields.

At 0x5c489a6 the demangler skips the lookup for R12D <= 0x2ff.
Otherwise R12D goes to EDI. The indirect call at 0x5c489b2 and the
separate core character escape call at 0x167d244 both address
0x64e1ea0. Its R_X86_64_RELATIVE addend is 0x1682bf0. The second caller
also requires its DL flag at 0x167d234. In the demangler a nonzero AL
branches to 0x5c48a4c and the call at 0x5c48a53 targets 0x5c48dbc
(inferred escape_unicode). Zero continues through the adjacent slot
0x64e1ea8 to core is_printable at 0x1681aa0. Its false result also
selects the escape block.

### Data interpretation and discrimination

The LEAs at 0x1682c07 and 0x1682cb8 address 33 packed headers and
767 delta positions. The shifts by 11 compare low 21-bit scalar limits.
The search selects the first strictly greater limit, advancing on equality.
The high 11 bits give a delta index. Starting at the preceding limit
(initially zero), the loop accumulates bytes up to but excluding the next
index minus one. That last position represents the header limit itself.
The return at 0x1682cd6 takes index parity. Thus each successive edge
toggles membership, starting false. The final sentinel exceeds every
scalar. Replay expands the sorted alternating intervals to a set.

Both independent MIT OR Apache-2.0 copies under
`src/node115-{db,l1-block-number-precompile}/vendor/` use inclusive
ranges in `src/tables.rs`. Replay checks source hashes, sorted disjoint
ranges and reachability through the 128-code-point lookup slices including
the fallback. In both `src/grapheme.rs` files GB9 suppresses a break
before GC_Extend or GC_ZWJ after earlier rules. We compare GC_Extend
membership alone, without equating it to a complete boundary decision.

| Classifier | True scalars | #115 only | Vendor only |
| --- | ---: | ---: | ---: |
| #115 linked predicate | 2232 | | |
| 1.13.3 (Unicode 17) | 2237 | 0 | 5 |
| 1.14.0 (Unicode 18) | 2274 | 0 | 42 |

Increasing delta[1] from 112 to 113 in memory preserves ordering and
adds exactly U+0370. Both subset checks reject the changed predicate.

The independent precompile Cargo.lock records derive_more-impl →
convert_case → unicode-segmentation. The former is a proc macro and
convert_case 0.10.0 uses grapheme_indices(true) in src/boundary.rs.
The db vendor directory alone does not establish an active build edge.
Neither copy establishes #115 linkage. This result excludes direct
substitution at the measured branch only. Other versions, other uses,
build-time dependencies and the target Cargo graph remain unresolved.
No progress gate or byte coverage changed.
