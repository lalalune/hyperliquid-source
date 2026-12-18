# RE-005 #3912 · Identify four JSON enums by both variant readers

Action-wire, Linux x86-64 node #115. Static `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses and decimal offsets. Source base 7e579f4337 and
[decoder peers](../RE-005-action-decoder-peers-2416260/). No execution
of the node, visor or harness.

## Evidence

The existing RE-010 caller comparisons alone do not distinguish enums
with the same number of alternatives. Follow the PLT32 fields at +128
and +219 in each complete caller. One seed processes a unit variant,
the other reads an externally tagged variant. Require agreement on
the ordered tag slice in both paths. The new Rust type assignments
are inferences about those identifiers. Original Rust names remain
unknown.

| Caller | Earlier candidate | Supported type | Unit seed | Other seed | Shared visit_str |
| --- | --- | --- | --- | --- | --- |
| 0x2416260 | SubDeployerVariant | Abstraction | 0x1e1fd30 | 0x1dee3a0 | 0x23c5330 |
| 0x241c5b0 | SignatureTrackerName | GovCategory | 0x1e228a0 | 0x1deb0c0 | 0x23c2ed0 |
| 0x241ddb0 | MarginMode | GovChoice | 0x1e20760 | 0x1debd70 | inlined |
| 0x25d7ab0 | HintKind | HintKind | 0x1e23620 | 0x1deaf30 | 0x25d3340 |

[build.sh](build.sh) copies the pinned RE-010 Rust harness and decoder
into scratch space, exposes the three replacement types in the direct
binary and supplies the additional Abstraction names. The four full
unlinked callers and relocation coordinates remain identical to the
prior candidates. [tags.py](tags.py) checks the full compiler symbols
and bindings through both seeds. It searches all same-length FDEs in
[0x1400000,0x2624460) before comparing the callers' operands.

* At 0x23c5330, +20 indexes lengths 1 through 15 at 0x5ec060, +51
  indexes one-byte names d through z at 0x5ec09c. Both jump tables
  agree entry by entry with the compiled offsets. The stores at
  0x23c53ed, 0x23c53d1, 0x23c5370, 0x23c53b9 and 0x23c5416 put
  indices 0 through 4 at output +1. The first index accepts d, e,
  default and dexAbstraction. Next come i or disabled, z, u or
  unifiedAccount, p or portfolioMargin. The f case goes to the error
  path at 0x23c541f with the 11-name slice at 0x642f2b0. Which alias
  the original source used for serialization remains open.
* 0x23c2ed0 uses 0x642f1a0 for accelerated, constitutional, ecosystem
  and electoral. The GovChoice seeds each inline yes, no and abstain,
  using 0x642f0c0. The HintKind slice at 0x6432c68 names dateTime, date,
  string, shortString, hlPerp, uInt and uDecimal.
* The three outlined visitors each have one qualifying FDE in the
  lane. Both seeds per type have respectively 4, 5 and 2 candidates.
  Requiring the visitor destination at +202 and +176 leaves one each.
  Each inlined GovChoice seed is already unique. The ordered tag tests
  require the relocated string pointer and exact length at every index.
  The negative controls rotate the names, flip the last fixed byte
  and swap the two seed destinations. Flipping the final byte alone
  was an ineffective initial control where the last field is masked.

## Implementation and comparison

[objects.json](objects.json) retains the original Rust code, relocations
and frame records. [comparison.json](comparison.json) contains extents,
raw mismatches, candidate lists and placed CIE/FDE/LSDA results.
Two builds give 15 distinct FDEs, 6,529 bytes, zero raw-equal bodies,
15 relocation-qualified, 5,930 unmodified equal bytes and all 5,905
fixed bytes equal. Every four-byte mask comes from the Rust object.
Frame records agree after placement, including any LSDA bytes.
Compiler path hashes affect section ordering. The comparison checks
each original frame before omitting its two record offsets and the
four-byte CIE distance for cross-build comparison. No code bytes are
omitted from that cross-build check.

The 24-unit direct builds inline part of the JSON error cleanup and
give 258 bytes for each local drop, against 103 in #115. Retain those
negative sizes and hashes. Separately the
[RE-002 Rust comparison](../RE-002-node115-json-error-cleanups-link/)
supplies the independent 103-byte candidate. Three FDEs qualify in
this lane. Choosing the closest to each caller predicts 0x2437610 at
+700, +666, +702 respectively and 0x25f9cc0 at +759. Both complete
target bodies agree with RE-002 linked hashes. The runner-up fails at
each caller. This is an ordering inference across different harnesses.
Their nested I/O cleanups and GOT calls remain covered separately by
RE-002.

Placing these 12 operands in the earlier peer diagnostics raises
agreement by 44 bytes to 698/718, 664/684, 700/720 and 757/777.
All placements reject a single-bit change at byte zero and at each
resolved field. Each caller still has five open fields, including
peek_error, error and three panic references. With serde_json 1.0.154 the compiled read.rs
location is 597:9 while #115 uses 570:9. The de.rs pair agrees at
1882:17. A second pair of builds with vendored 1.0.152 in
[older.json](older.json) reproduces 570:9 and 1882:17 in all four
parents, with the same 15 code bodies, relocation fields and placed
frames. The offline lock differs only in the serde_json version. This
narrows the version question without selecting an exact source. The
1.0.151 read.rs in RE-007-node115-dex-registry-identity-batch-6 also
has the increment at 570. Absolute vendor paths differ and no location
address is credited. Remaining seed and visitor fields, full data placement
and whole-ELF identity stay open. No credit for these diagnostics
or for shared visitors in exchange, consensus and dex-registry.
No registry or gate changes.

## Reproduce

Use Rust 1.95.0 with the vendored offline lock, 24 codegen units,
ThinLTO, opt-level 3, overflow checks and save-temps. From the repository
root run the following. [offline.log](offline.log) records both pairs of builds.

~~~sh
p=research/work-items/RE-005-action-json-tags-2416260
for d in work/tags-first work/tags-second; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/tags.py" --objects "$d/target"
done
for d in work/tags-older-first work/tags-older-second; do
  bash "$p/build.sh" "$d" 24 152
  python3 -B "$p/tags.py" --older --objects "$d/target"
done
python3 -B "$p/tags.py"
python3 -B "$p/tags.py" --older
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
~~~

Next distinguish the 1.0.151 and 1.0.152 candidates through other
locations and resolve the two error calls with independently compiled
definitions.
