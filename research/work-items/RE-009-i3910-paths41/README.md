# RE-009 #3910 · Storage path, archive and error dependencies

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison at registry baseline `a75b51a99d25661bbe74bc854e1bbaf11841283f`. These 22 existing Foundation windows include nine first-party entries and thirteen dependencies. The ledger contains 24 calls, three address loads and one RELATIVE pointer to the group. All IDs, addresses, labels, owners and earlier candidates remain attached. No range, runtime claim or milestone is added.

| Comparison | Equal text bytes of 5,933 | Correct fields of 165 | Exact bodies |
| --- | ---: | ---: | ---: |
| Unlinked compiler sections | 5,312 | — | — |
| Previous registry candidates, 88 masks spanning 352 bytes | 5,616 | — | — |
| First placement, all 22 bodies withheld | 5,919 | 161 | 19 |
| Revised after seeing failures, all 22 bodies withheld again | 5,933 | 165 | 22 |

**Four choices changed after the first comparison.** `blind.log` records the original two predictions. `first.log` and `comparison.json` preserve each disagreement. `prediction.json` is the sealed plan with SHA-256 `cae8ec98bd90b205ba1ed8d3a5504abf272b2869a5fff41b55222f50b74dfe9a`. `refine.py` and `refinement.json` record the subsequent test of independent evidence. `placed.bin` is the concatenation of the revised compiler bodies with no masks, SHA-256 `4d35bb717084bbdf700d9c04c4a264bff52be384283253c53c08093ac337f297`.

This is a retrospective experiment. Prior work supplied the root addresses, candidate roles and some outside witnesses. During setup the historical mapping of the four rolling writers to bare writers was visible in `RE-009-i3910-archive-lines/roles.py`. The predictor does not load that mapping. It derives the choices from disjoint producers, unlinked shapes, schema strings and matching scalar serializers. The four choices are a reproducible cross-check of previously known results.

## Placements

The verifier checks the complete target hash and replaces all 22 bodies with zeros, then separately with traps. It removes those FDEs and rejects any overlapping peer. The predictor takes zero-filled compiler fields from the oldest available candidate of each chain. For each four-byte PC32, PLT32 or GOTPCREL field it applies signed `S + A − P` with addend −4. The two redactions must produce identical bytes, evidence and alternatives. The intact comparison checks every instruction boundary, destination and covered byte. Offsets below are decimal.

| Start | Length | Prior raw | Initial raw | Evidence for the placement |
| --- | ---: | ---: | ---: | --- |
| `0x14cbdd0` | 110 | 96 | 110 | Only matching subsequent constructor in the local cluster, `0x14cc590` |
| `0x14ce760` | 120 | 100 | 120 | Direct formatting siblings bracket the indirect variant. Nine nearby users agree on the LimitedWriter table and suffix |
| `0x14fcb40` and `0x1531e10` | 20 each | 16 each | 20 each | 61 String display peers agree on the padding slot |
| `0x1539de0` | 207 | 189 | 207 | Outlined sorted bulk push and nearest iterator, conditional on helper reuse |
| `0x1536620` and `0x15366a0` | 115 each | 97 each | 112 each | Spawn and wait diagnostics. Revised argument type below |
| `0x51c3960` | 360 | 335 | 360 | Ten disjoint rolling cleanups validate the nearest File and registration releases. The File supplies the flush |
| `0x14c3950` | 354 | 348 | 354 | Unique `OpenOptions::open`, optional writer used by adjacent preparation and local panic closure carrying `base/src/liner.rs` |
| `0x2009c20` | 257 | 248 | 257 | State decoder uses Content drop `0x21d8eb0`. The 401-byte conversion family lacks exactly one option visitor, `0x211eb80` |
| `0x26b3210`, `0x2781b80` and `0x2abb810` | 192 each | 184 each | 192 each | Enclosing archive normal and unwind releases all identify `0x2310540`. A fourth vector checks the rule |
| `0x26a7a70` | 194 | 170 | 186 | Owning vector of 1,000-byte pairs. Revised row release below |
| `0x1769c30` | 194 | 170 | 194 | Separate 304-byte loops in `0x1768aa0` and `0x1768f50` select `0x1768cd0` |
| `0x4e39e40`, `0x4e3a980`, `0x4e3ab60` and `0x4e3c1e0` | 477 each | 474 each | 477 each | Daily archive, height, transaction lookup and hash-to-height producers. 29 other local wrappers select `0x4e507b0` |
| `0x14cb740` | 72 | 57 | 72 | Three six-method error tables share a front method that agrees with the constructor object on the backtrace drop |
| `0x1533e80` | 346 | 300 | 346 | Two optional writer cleanups agree on the I/O release. Of ten WriteZero records only `0x63fd680` lies between adjacent diagnostics |
| `0x38f8cd0` | 965 | 929 | 965 | Sibling clear supplies the native column-family destroy slot. Six navigation users select `0x646ebc0` and the adjacent site selects `0x646ec38` |

The four rolling producers are `0x5b57860`, `0x5828a30`, `0x57c5120` and `0x57c49f0`. The value shapes separately check the five archive keys and the two lookup keys. The block index shares the hex key conversion with the transaction index and the scalar writer with height. A second matching 578-byte writer calls a different payload serializer. `prediction.json` records every candidate by field, including dissent from other wrappers and the four distinct outside flushes reached from the rolling cleanup family.

### First failures and independent follow-up

* The spawn and wait paths initially inherited the direct String formatter `0x1531e10` from a sibling error. Both +18 fields differed by three bytes. The parent `0x1535fd0` saves a pointer at `rsp+0x48`, reads two words at that pointer plus eight and passes the address of the saved pointer in RDI at +723 and +831. Its inline error at +1317 passes the same slot address to the formatter loaded at +1333. Three other fields in that parent agree on `0x1500960`, one of 18 reference adapters. In `borrow.rs` the reference and direct variants have identical 115-byte instruction shapes and different +18 symbols. The unwinding `shell.rs` variant differs at +70 and +92 until the I/O error drop is address-taken. The earlier `ownership.rs` variant is 94 bytes. This distinguishes the level of indirection without proving the original source name.
* The pair-vector release initially followed the input iterator and projection directly to `0x2781840`. Both +49 and +145 missed in all four bytes. `ownership.rs` instantiates vectors of 992-byte rows and 1,000-byte pairs, an input iterator and the in-place output guard. All four use the same out-of-line Drop symbol in each of three builds. The disjoint unprefixed vector `0x29f33e0` and the guard `0x2304b90` reached via `0x231bc30+488` each select `0x230e6e0` twice. The revised inference transfers the vector and guard binding. The 555-byte release has another matching copy. The input iterator `0x28262a0` and direct projection path actually call the 696-byte variant, disproving universal sharing. The synthetic dispatcher is 527 bytes and does not stand in for the measured 514-byte projection. The separate `RE-009-i3910-row-link` compiler model supplies that shape.

### Limits and controls

The 207-byte bulk builder occurs with a 2,055-byte helper in one build. Keeping ordinary split and removal users also emits a 1,662-byte version of the same symbol and an outlined 660-byte child. The outside 213-byte builder selects the inlined variant. The first plan assigns the complementary outlined copy to the hidden builder. The later `survey.json` checks visible direct E8/E9 fields in disjoint FDEs and RELATIVE slots. It finds four callers of the hidden builder, one for the inlined helper and none for the outlined helper. This survey cannot rule out other materializations. All eleven matching 143-byte iterators have outside callers. The nearest rule agrees with the outside 213-byte builder and predicted `0x153e3f0` here. The next closest, `0x153e560`, is also live. The six compiler aliases in `split.rs` include String, PathBuf and byte-vector layouts. Distance and complementary use are placement assumptions, and do not settle element type.

All 22 FDE ranges and normalized frame programs agree. The compiler records for the bulk builder and Family map each carry four extra trailing `DW_CFA_nop` bytes, checked with `tools/unwind_compare_115.py`. The other twenty frame comparisons agree directly. All 19 LSDA payloads agree across 470 bytes. Six original and three later models check whole compiler sections directly. The remaining frame witnesses use disjoint peers, including alternate strides for vector cleanup. This comparison excludes physical FDE pointer placement and gives no separate unwind or data credit.

The verifier rejects 5,933 one-byte flips, 165 one-byte displacement shifts, 484 alternative destination substitutions, direct access to withheld functions and incorrect linker, symbol and table bindings. A separate 88-field check shows what the earlier masks would have accepted. These local placements leave source-type ambiguity, other callers, true original link layout, allocator and runtime behavior and full Storage identity open.

## Replay

Run from the repository root with Python 3.12, Capstone 5.0.7 and the pinned ELF. Add `--historical` when the local Git history contains the base. This checks 22 exact original registry rows and 75 pinned input files, and binds seven external source files to the baseline. `previous.json` retains all 35 original and predecessor records through their original references.

```sh
p=research/work-items/RE-009-i3910-paths41
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For fresh compiler objects use Linux x86-64 with the baseline sources plus this packet, rustc 1.95.0 and its standard sysroot. `collect.sh` keeps the selected post-ThinLTO objects before executable linkage. The original 120 objects came from one nice-17 CPU on existing Boat 08. Fourteen follow-up objects came from a less loaded existing Boat 09 with the same limit. No probe or captured node ran. The probes are MIT and retain upstream sysroot licensing. Assembly and temporary relocations come from the named compiler objects and earlier licensed inputs.

```sh
p=research/work-items/RE-009-i3910-paths41
w=work/paths41
for part in build more shared; do bash "$p/$part.sh" "$w/objects"; done
for part in ownership shell borrow; do bash "$p/$part.sh" "$w/owners"; done
python3 -B "$p/verify.py" --historical --deps "$w/objects" --owners "$w/owners" --propose "$w/replacements.json"
python3 -B -O "$p/verify.py" --export "$w/second" --propose "$w/second.json"
cmp "$w/replacements.json" "$w/second.json"
for item in placed.bin comparison.json survey.json; do cmp "$p/$item" "$w/second/$item"; done
```

The six compiler logs, `extract.log`, `owners.log` and `offline.log` contain the observed results. Replay re-extracts 55 selected sections, checks all 134 object hashes and compares both redaction runs byte for byte. Registry proposals are optional files outside this packet.
