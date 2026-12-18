# RE-005 #3912 · Action decoder jump tables and call destinations

Component action-wire. Linux x86-64 hl-node #115, ELF virtual addresses.
The static input artifacts/node/115/hl-node has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f307a2aa4de630393eff25223b4ce2e0432c3f46. Rust inputs are the
[RE-010 harness](../RE-010-alt-action-deserializers/harness/) and
[decoder crate](../../../src/node115-alt-trading-action-deserialize/).
The harness was compiled but never run. No captured program ran.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

Question: can independent data and callers place the remaining PC-relative
operands of the first-party decoder sections at 0x180f630 through 0x25e1cf0?

[starts.json](starts.json) freezes the 271 RE-010 records in the
action-wire shard with component action-wire, start in
[0x1400000,0x2624460) and no reuse marker. The baseline has 104
first-party bodies and 167 dependency witnesses. The latter receive
no credit. Each original body is read from the immutable prefix of
RE-010 bodies.bin. Check its digest, complete .eh_frame FDE bounds,
all unmasked bytes and the RE-010 referents before placement.

[comparison.json](comparison.json) and [placed.bin](placed.bin) cover
92 improved FDEs. Of 42,383 bytes, 38,132 agreed before and 40,097
agree after placing 511 four-byte ELF relocation fields. Nine complete
bodies now agree raw, 83 agree outside 609 residual fields (348 PC32,
213 PLT32, 48 GOTPCREL). Twelve subjects stay unchanged. All 92 targets
already had windows. The 92 placed hashes are distinct. There are only
89 distinct unlinked code hashes. 0x21d4680 and 0x21d4c70,
0x21d4830 and 0x21d4b00, 0x24a5c50 and 0x25e1cf0 share bytes across
different symbols. No new window, twin, helper or gate credit.

| Raw FDE [start, end) | Compiled role | Raw bytes before → after |
| --- | --- | --- |
| 0x1844870–0x1844a82 | SettleOutcomeArgs field bytes | 526 → 530 |
| 0x184ae90–0x184aff1 | RegisterTemplateArgs field bytes | 349 → 353 |
| 0x18a66f0–0x18a6742 | ValidatorL1VoteAction drop | 70 → 82 |
| 0x21d3750–0x21d3805 | Hip3SchemaInput field string | 177 → 181 |
| 0x21d3810–0x21d38c5 | Hip3SchemaInput field string | 177 → 181 |
| 0x21d9f60–0x21da11f | SpotDeployAction drop | 411 → 447 |
| 0x21da430–0x21da4bd | Hip3StarOperation drop | 121 → 141 |
| 0x21da500–0x21da555 | UserOutcomeAction drop | 81 → 85 |
| 0x21dbae0–0x21dbb2b | TrailingStopOrderAction drop | 63 → 75 |

### Observed data and inferred placements

[place.py](place.py) excludes the entire subject address span from its
data reads. In .rodata each aligned signed word at P votes for P+word
as a first destination. For each potential base, require every word to
equal the corresponding compiler destination relative to that base.
Use unique matches only. The 49 table references give 500 entries.
Capstone checks each branch destination against the independently
compiled section's instruction starts. 16 further PC32 operands select
unique runs of at least four constant bytes. No slice array passed the
uniqueness test. The two 181-byte visitors have different unlinked
hashes and select 0x5e4798 and 0x5e47c0 respectively.

A single-base decode initially produced interior-instruction destinations.
At 0x2416260, field +139 has addend -4. Field +238 has addend 20 and
selects a second table 24 bytes later. The first Rust record runs to
the end of the pool, so its apparent seventh destination +227 becomes
+251 relative to the second base. The target LEAs select 0x5ec8c8 and
0x5ec8e0. The indirect jumps end at +152 and +251. Require the entire
rebased suffix to agree before splitting. The same check gives these
pairs of tables, each with the indicated number of entries per base.

| Start | First base | Second base | Entries each |
| --- | --- | --- | ---: |
| 0x2416260 | 0x5ec8c8 | 0x5ec8e0 | 6 |
| 0x241c5b0 | 0x5eca94 | 0x5ecaa8 | 5 |
| 0x241ddb0 | 0x5ecabc | 0x5ecacc | 4 |
| 0x25d7ab0 | 0x5effb4 | 0x5effd4 | 8 |

[extract.py](extract.py) retains an unambiguous object occurrence per
build and caller. Match full code, every relocation and all referents.
Keep the full Rust hash and LLVM suffix. Local names stay scoped to
their object. For each field use the union of matching peer sites
within each build. Exclude the same VA, full caller name and source body
hash. Require two other body hashes, unanimous destination, -4 addend,
a complete FDE start or PLT range for a direct edge and an aligned GOT
slot for an indirect one. Repeat with each subject unreadable during
its prediction. The table of witness lists is indexed from zero.

249 direct and 191 GOT predictions agree. For example, 0x186c130,
SetBole visit_seq, improves from 1,945 to 2,033 of 2,137 bytes with
12 direct calls and 11 GOT references. 107 of these predictions across
the packet select 0x64df4a0, with RELATIVE addend 0x635de30.
0x64df508 uses the dynamic memcpy import. The slot alone is placed.

### Helpers and negative results

[callees.py](callees.py) follows full symbols in two builds (16 and
5 units). It compares definitions with at least 32 fixed bytes against
all same-length FDEs in this lane excluding their callers. Only actual
compiler relocations are masked. Where peer evidence is insufficient,
require a single candidate across all available definitions and a hit
in every one. Two additional PLT32 edges pass. 0x23bf0a0 +22 selects
0x1fa9ba0 (975 bytes, 815 fixed). 0x23bf460 +19 selects 0x1fa4a20
(841 bytes, 705 fixed). These are variant_seed instances.

Of 318 direct comparisons at 167 distinct sites to 61 in-lane
destinations, 300 agree outside relocations, 17 differ in extent and
one differs at fixed offsets +87 and +90 (0x24fa670, five-unit build).
158 sites reaching 53 distinct destinations have at least one matching
definition. In particular 0x21da430 +53 selects 0x21da710 but both
harness builds give 185 versus 190 bytes. The
[optional-list comparison](../RE-005-node115-wire-low-proxy/) independently
accounts for this difference. Raw equality of the enclosing destructor
does not establish the callee.

[drops.py](drops.py) checks a case in which the peer vote was wrong.
At 0x18a3bd0 +562 it predicted 0x21db7e0. In the five and sixteen
unit builds, VoteGlobalAction +251 and ValidatorL1VoteAction +78
refer to the very same local OutcomeDeployOperation symbol. The
former parent also calls the validator drop at +562. Recover candidate
copies of the three bodies by comparing fixed bytes only. Find their
tables in .rodata without using their PC32 fields. The hypothesis is
that a copy of this local graph has all three table bases in one 4 KiB
page, with exactly one occurrence of each role.

| Vote parent | Validator drop | Outcome drop | Table bases, same order |
| --- | --- | --- | --- |
| 0x18a3bd0 | 0x18a66f0 | 0x18a5c80 | 0x4b0804, 0x4b0a04, 0x4b09d4 |
| 0x1db1b80 | 0x1db40e0 | 0x1db36f0 | 0x5cf618, 0x5cf818, 0x5cf7e8 |
| 0x21da120 | 0x21db7e0 | 0x21dab20 | 0x5e4bfc, 0x5e4f64, 0x5e4dcc |

All three complete groups agree on all three calls and the validator
+72 sdallocx slot predicted by both other roles. The first group
supplies four placements, superseding the failed peer prediction
recorded in local.overridden. The others are controls. Five more
copies are on incomplete pages and supply no placements. In particular
the tail at 0x1c5f5f0 +78 selects [0x1c5ebc0](../RE-001-i11355-w28-action-call-destinations/)
of size 1,077, unlike the 789-byte Outcome drop. This page test is
an inference specific to this graph, selected after seeing the mismatch.

Eight final predictions failed. These fields stay masked and the raw predictions
and observations remain in misses. 0x180f630 +351/+465 gave different
visit_u8 destinations. 0x18a3bd0 +299/+421 selected other copies
of drop helpers. Four calls in 0x21d2100 and 0x21d2280 had unique
in-lane candidates but actually target 0x26f99a0 or 0x26f9830 outside
the search interval. The four-build intermediate prediction for
0x18a5c80 +640, 0x21d62c0 versus 0x187d0a0, lost consensus with the
three-unit build and also remains masked.

Place only successful predictions into original four-byte zero fields
as destination minus field VA minus four. Flip a bit at every placed
field and byte zero of every improved FDE. All must fail the remaining
mask comparison. This measures conditional linker predictions for
previously selected code. It leaves ambiguous helpers, data, vtables,
nested relocations, CFI, LSDA and the component denominator open.
Next distinguish the short drops at 0x18a3bd0 +299/+421. Both copies of each call the same allocator.

## Reproduce

Linux x86-64, Rust 1.95.0, opt-level 3, overflow checks, ThinLTO,
save-temps, offline locked Cargo with x86_64-unknown-linux-gnu target.
Use two new sets of target directories. The RE-010 fixed build path
must be available during each serial build. [offline.log](offline.log)
records tool and input hashes, both object passes, signed displacement
checks, misses, raw excerpts and tests. [bodies.py](bodies.py) also
replays all 271 complete source sections from the first build set,
including ambiguous definitions omitted from peer evidence.

```sh
d=research/work-items/RE-005-action-decoder-links-186c130
for dir in work/dec13 work/repeat13; do
  CARGO_BUILD_JOBS=4 python3 -B "$d/extract.py" --build "$dir"/{24,16,5,4,3}
done
python3 -B "$d/drops.py" work/dec13/{16,5}
python3 -B "$d/bodies.py" work/dec13/{24,16,5,4,3}
python3 -B "$d/place.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
```
