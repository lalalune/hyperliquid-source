# RE-002 #11364 · Which #115 frames have an object comparison at the current registered extent?

Build provenance and exception metadata across components. Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `979e2fa219541d989738686f494d3d5c00d0d557`. The 42 input pins in
[summary.json](summary.json) were unchanged through
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. The catalogue SHA-256 is
`6f9bde5c78524c3cd3b364d36f8a5bc11c31fc299b3ee4524912f233b2f6b4db`.
Static analysis only. No registry edits or acceptance gate changes.

## Evidence

The catalogue contains 129,811 aligned windows. This join recomputes the target
body SHA-256 for every window, requires equal start **and end** to the decoded
FDE range and applies the bulk comparison's relocation qualification.
[The 121 exclusions](ineligible-windows.tsv) comprise 103 unqualified
intervals and 18 starts with no FDE. Unmatched-extent proposals are outside
the aligned catalogue. Addresses in TSV files are hexadecimal linked ELF VAs,
ends exclusive. Sizes and JSON addresses are decimal.

| Set | FDEs | FDE bytes | LSDAs | Decoded LSDA bytes |
|---|---:|---:|---:|---:|
| All target records | 135,313 | 7,803,680 | 52,682 | 2,667,338 |
| Qualified complete ranges | 129,690 | 7,323,664 | 48,565 | 2,233,595 |
| At least one equal candidate | 112,037 | 6,040,484 | 37,643 | 1,624,171 |
| Padding only as best result | 376 | 20,828 | 172 | 6,598 |
| Other differences as best result | 13 | 1,020 | 13 | 556 |
| Missing from the joined comparisons | 17,264 | 1,261,332 | 10,737 | 602,270 |
| Outside the qualified set | 5,623 | 480,016 | 4,117 | 433,743 |

Of the 129,690 qualified **code** windows, 70,249 compare raw and 59,441
require normalization. FDE equality above is the repository's normalized
record comparison. [Uncompared](uncompared.tsv) includes all 5,520 FDEs
with no overlapping aligned catalogue window and the 103 unqualified ones.
Since [the earlier 7,307-row census](../RE-002-i11364-uncompared-records/),
1,690 entered the qualified set and six left it. Three former bulk equal
rows no longer have any aligned window and are [excluded](excluded.tsv).
[Missing](missing.tsv) divides 17,264 starts among 8,336 formerly not built,
584 failed builds, 522 other builds, seven native and 7,815 absent from the
bulk open list. These are historical reasons. No search of all possible
producer builds is implied.

[Residuals](residual.tsv) retain all 389 qualified starts with a comparison
but no equal candidate in the joined sources. [Ambiguous or flagged
observations](ambiguous.tsv) preserves weak or multiple records, differing
results, prior leads, fresh candidates and object rechecks. Flags overlap.
In particular 0x3f1b650, 0x3f219a0 and 0x3f25bd0 are open in the call-site
analysis, yet all have a matching variant record from the same
`Result<Annotation, serde_json::Error>` drop. The three target tail calls
resolve to different addresses. Equality of this candidate cannot establish
the producer of the three `Hip3Schema` drops.

The 457 [marked target frames](boundaries.tsv) are independently recovered
by decoding CFA instructions and requiring four extra trailing nops. All 457
start/end/FDE VA/nop counts agree with the earlier boundary list.
331 have equal candidates, 50 have only padding differences, 55 lack a
comparison here, 20 have no aligned window and one is unqualified.
Consequently the set of 457 target marks differs substantially from the set of
376 best-result padding discrepancies. An unmarked last FDE is possible.

## Reproduce

Run from the repository root with Python 3.12.14 and rustc 1.95.0
(`59807616e`, LLVM 22.1.2), Cargo 1.95.0, target
`x86_64-unknown-linux-gnu`. Observed on Darwin 25.6.0 arm64. The cached
locked crates of the wave9 harness and the snapshot harness's existing
vendor paths are needed. No network, Linux linker or captured execution.
The first check replays the retained data with no compiler.

```sh
P=research/work-items/RE-002-i11364-pair23-A-frame-join
D=$(mktemp -d work/i11364-frames.XXXXXX)
python3 -B "$P/check.py"
sh "$P/build.sh" "$D/builds"
python3 -B "$P/join.py" "$D/out" --builds "$D/builds"
for f in "$D/out"/*; do cmp "$f" "$P/${f##*/}"; done
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

The [offline log](offline.log) contains the captured build output, join
and check. The first run used the manifest's 16 units before separately
overriding the same release setting to 1 and 8. [build.sh](build.sh)
consolidates those commands into one loop. Cargo used one job, ThinLTO,
opt-level 3, overflow checks and saved intermediates. As in the bulk study on
macOS, the jemalloc native build is disabled and the linker is `/usr/bin/true`.
Only emitted x86-64 ELF relocatable files are consumed. Object names, hashes
and symbols may be path or host dependent. A second pass over the six saved
builds regenerated identical TSV rows and raw object inputs. Independent clean
build reproducibility across paths is unmeasured.

## Implementation and comparison

[join.py](join.py) uses the authenticated ELF and the shared #115 reader.
Bulk and variants provide record digests bound to the start, with the range
inside the digest. It checks equal digests and verifies the opposite padding
digest for padding rows. A mismatch label without the original record can
only be checked for inequality. Staking adds its own producer rows. Other
inputs include action dispatch, serialization, fees, vote cleanup, Pc
writers, EVM RPC, ABCI and orderbook. Input paths and individual source
counts are pinned in the summary. Where available, saved compiled frames
are compared again. Other observations, including four settled cases from
the call-site rebuild log and the fees results, are imported as previously
reported. They do not describe fresh builds in this packet. Six old
serialization LSDA extracts end before the reader can finish a ULEB128
and were skipped, with addresses in the log. No missing bytes are invented.
The earlier `prior.tsv` pointers alone receive no credit. Results prefer
equal, then padding, then differences, preserving competing verdicts. The
complete ordered join has a SHA-256 in the summary. The TSV subsets
overlap and are not additive.

[emitted.py](emitted.py) tests the 17,988 distinct qualified ranges with
no prior equal candidate or a target padding mark. The two producing
harnesses are bulk IDs 172 (snapshot vectors) and 123 (wave9). Each was
compiled at 16, 1 and 8 codegen units. [Objects](objects.json) enumerates
the matching object hashes and distinguishes 39 weak starts excluded from
fresh evidence because fewer than eight bytes lay outside their fields.
Across 208 ELF objects including repeats and objects without frames there
were 3,628 FDEs. All 54 marked FDEs were last in their object and ended at
eight-byte alignment. A further 66 final records were unmarked. The
[95 raw observations](emitted.jsonl) span 30 distinct target addresses.
They contain 26 equal and 69 padding comparisons. The 20 historical padding
candidates from harnesses 172 and 123 all reproduced in the 16-unit builds,
with marked compiler FDEs at 8/8 (202-byte snapshot function, eight targets),
12/12 (614-byte drop, nine targets) and 3/3 (249-byte deque drop, three
targets). None of the six builds removed those differences.

Four previously missing addresses now have equal candidates. They cover
485 code bytes, 447 raw equal and 441 of 441 outside fields, 176 normalized
FDE bytes and one 12-byte decoded table.

| Target VA | Code bytes | Literal bytes | Producer | FDE bytes | LSDA bytes |
|---|---:|---:|---|---:|---:|
| 0x22fcd10 | 171 | 163 | 123 at 1 unit | 44 | 0 |
| 0x5947420 | 171 | 163 | 123 at 1 unit | 44 | 0 |
| 0x59538b0 | 51 | 39 | 123 at 1 unit | 28 | 0 |
| 0x5b16960 | 92 | 76 | 123 at 8 and 16 units | 60 | 12 |

The 171-byte pair binds the same compiled body but its displacement at
+151 selects 0x244c5a0 versus 0x51e3a10. Across the nine 614-byte targets
there are nine distinct vectors of referenced addresses. Each observation
keeps both code hashes, every relocation mask and each field as
`[byte offset, ELF kind, symbol, addend, signed target value, address]`.
Here only kinds 2, 4 and 9 occur. Masks are four-byte PC32, PLT32 or
GOTPCREL operands. Address means field VA plus signed value minus addend
and can designate a GOT slot. No equality of destinations is inferred.

CIE personality references are compared by name with the four-byte
displacement normalized at +19 when present. FDE +4 (CIE distance), +8
(initial PC) and, with LSDA, +17 (table reference) are resolved through the
records they name. Range, CFA, personality, decoded table and types are
compared, with four trailing DW_CFA_nop bytes reported separately. Fresh
records have no type entries. The JSONL retains both sides' raw CIE, FDE,
decoded LSDA bytes and type lists. Alignment beyond the decoded LSDA is
outside this comparison. [check.py](check.py) verifies the retained frames,
target references, 5,623 sizes and all 135,313 header entries, and rejects
mutations of a CIE, FDE, LSDA, final position, extent, destination and
verdict. The join also checks truncated, unqualified and abutting windows.

## Results and limitations

The earlier sources and this packet establish candidates under a
relocation-masked binding rule. No source identity, helper closure,
production codegen partition, native GCC rebuild, final linked ELF or
full-section equality is claimed. The header check covers #115's own
lookup order and relative pointers. A linked source-built node remains
necessary for the three whole-section comparisons. Independent concurrent
work is outside this pinned join. Next, follow the missing placement
windows back to their producing crates and compare destination-specific
variants, keeping the 13 non-padding discrepancies separate from weak
bindings.
