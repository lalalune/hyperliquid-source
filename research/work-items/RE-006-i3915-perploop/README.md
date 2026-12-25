# RE-006 · #3915 · Perpetual matching in both exchange layouts

The independent Rust engine returned the same projected results as Linux x86-64 node #115 in **602 paired scenarios across eight direct caller sites**. Both complete engine symbols have unequal extents. The shard reports two `extent-mismatch` comparisons with no masks or identity credit. No component gate changes.

- Component `orderbook`, artifact `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Starting revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Overlap checked against `6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0`. The cleanup evidence below has no additional registrations.
- All addresses are ELF virtual addresses with exclusive ends. Bytes, call targets and replay observations are measured. Rust types, field names, inferred roles and the source-level algorithm are hypotheses constrained by those observations.
- All node code and all linked probes are interpreted offline. Only the independent ownership unit tests run natively. No chain, network, keys or production state are involved.

## Reproduction

Run at the repository root on x86-64 Linux. The measured environment used rustc 1.95.0 (`59807616e1fa2540724bfbac14d7976d7e4a3860`), LLVM 22.1.2, GNU binutils 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. The two Rust files compile directly against core or std. They have no Cargo dependency graph.

```sh
set -eu
export RUSTUP_TOOLCHAIN=1.95.0
p=research/work-items/RE-006-i3915-perploop
mkdir -p work/perploop
export TMPDIR="$PWD/work/perploop"
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node "$p/engine.rs" "$p/drop.rs"
rustc -Vv
ld --version | head -1
python3 -B -c 'import sys,capstone,elftools; print("Python",sys.version.split()[0],"Capstone",capstone.__version__,"pyelftools",elftools.__version__)'
rustfmt --edition 2021 --check "$p/engine.rs" "$p/drop.rs"
rustc --edition=2021 --test -Copt-level=3 -Coverflow-checks=yes -o "$TMPDIR/drop-tests" "$p/drop.rs"
"$TMPDIR/drop-tests" --test-threads=1
python3 -Bu "$p/drops.py"
python3 -Bu "$p/flow.py"
python3 -Bu "$p/compare.py"
```

[offline.log](offline.log) is the successful read-only verification run. To regenerate the records, append `--save` to each of the last three commands in the same order. This also writes `research/byte-windows/ob-perploop.json`. The ordinary commands reject any generated-file drift. The manifest covers packet files. The separate shard hashes both source excerpts, and the registry must pin [bodies.bin](bodies.bin) and [records.json](records.json).

The first cross-host check found an `AssertionError` for `drops.json` when the optional `rust-src` component was installed. The linked Sweep probe contained the local sysroot prefix in its B-tree panic locations. This changed `.rodata` from 96 to 130 bytes, moved unwind references, changed an LLVM symbol suffix and changed the whole probe ELF digest. All 4,025 bytes of linked `.text` and both replay body excerpts already agreed. The report differed in 18 places. One was the linked digest and 17 were occurrences of symbol names containing the changed suffix.

The Sweep compile in [drops.py](drops.py) now maps `$(rustc --print sysroot)/lib/rustlib/src/rust` to `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860` with rustc's `--remap-path-prefix`. That is the Rust 1.95.0 distribution's source prefix when `rust-src` is absent. This happens before compilation. The comparison still checks the full linked digest, names, relocations and placement bytes. [cross-build.log](cross-build.log) contains the original differing hashes and the two fresh read-only replays, using pyelftools 0.33 without `rust-src` and 0.32 with it. The nine generated packet files and separate comparison shard are unchanged.

## Complete target functions and callers

| Engine start | End | Bytes | SHA-256 |
|---|---|---:|---|
| 0x5901dd0 | 0x5905ce9 | 16,153 | `69712a6423044cdfd8b9a5ddf17ffa1a7c6346381471234df8aa587d04e4b2c6` |
| 0x5909b30 | 0x590da49 | 16,153 | `368701b152fa985ad4852bfa862db2edefb73b7c15f5c425be49a1e259f6ecc4` |

[compare.py](compare.py) requires whole FDEs, complete sequential decoding, instruction boundaries for every immediate jump, both jump tables and every nonzero landing pad. It scans `.text` for rel32 calls, then decodes each enclosing FDE to establish the call instruction. This identifies the eight E8 sites below. Indirect callers elsewhere remain possible.

| Caller role | First caller / call | Second caller / call | Invocations per layout |
|---|---|---|---:|
| Placement, including modification paths | 0x58fc770 / 0x58fcdce | 0x5900070 / 0x59006ce | 1,867 |
| Stored-order activation | 0x58f1c20 / 0x58f3542 | 0x58ef750 / 0x58f1072 | 132 |
| Midpoint, TIF 1 | 0x58f4c70 / 0x58f4ff2 | 0x58f5060 / 0x58f53e2 | 6 |
| Midpoint, TIF 4 | 0x58f5450 / 0x58f57d2 | 0x58f5840 / 0x58f5bc2 | 6 |

The two engines align instruction for instruction at a delta of 0x7d60. Each has 2,996 instructions, 185 call instructions and 241 direct conditional branches. The static comparison verifies instruction lengths, opcodes and unchanged bytes outside each specific displacement. Eighteen exchange accesses at offsets from +0x7c0 shift by +0xb70. Thirteen calls select nine helper pairs. The TIF and maker-status tables start at 0x936ecc and 0x936ee0 in the first layout and 0x936f14 and 0x936f28 in the second. Capstone reports a two-byte displacement for two prefixed movd instructions, so the verifier checks the signed four-byte field in the original encodings directly. The two LSDA call-site tables at 0x3d789c and 0x3d7c64 contain the same 489 bytes, 80 entries, 65 nonzero destinations and 52 distinct pads per function. [records.json](records.json) lists actual call VAs, direct or GOT destinations, callee FDE hashes, data references, jump targets, LSDA hashes and caller bytes in `target_inspection`.

The panic locations at 0x64b65b8, 0x64b6570 and 0x64b6588 name `l1/src/book/book/impl_insert_order.rs` at 197:17, 593:43 and 597:54. They are referenced by the absent-size assertion, missing level head and missing maker slot paths. The position of those paths corroborates ownership of the FDEs.

## Reconstructed operation and new observations

[engine.rs](engine.rs) is one independently authored insertion implementation. The two compilations select the exchange layout and corresponding helper families. The ABI passes output, book, owned request, priority flag, score and exchange in the six integer argument registers and the event vector on the stack. The 0xe0-byte request carries an optional quantity, child OIDs, builder rows, price, side, reduce-only flag, client ID, prior ID, owner and TIF. Helpers are linked at the addresses in `SAME`, `PAIRED` and `DATA`. Opaque data stays at the machine ABI. The helper implementations for risk, pricing, settlement and order indexes remain supplied by the target.

- Admission clones owned vectors, tests the asset halt set, account and crossing rules, then priority eligibility, position, tick, minimum and risk. The tick helper 0x5a01110 consumes price in RDX. A product over 2^63−2 fails even when representable as u64. The effective crossing price also participates. The 20-byte all-ff and all-ee constants at 0x93e30b and 0x93eb11 exempt two synthetic owners from the 10,000,000 lower bound. New OIDs saturate. A prior ID is reused.
- The midpoint callers average both sides with integer floor, multiply in binary64 by 1.03 / 0.97 or 1.2 / 0.8, call 0x63efe40, then divide by the tick. Side 1 adds a tick even at an exact multiple. With bid 50,049 and ask 50,051 the observed requests are 51,552 / 48,550 and 60,060 / 40,041. The first pair exercises half ties. The four `tie` traces retain actual floating-point input bits. These callers are original #115 code on both sides of the comparison.
- Maker status 0 can retry once. User mode 4 checks exchange +0x7b8, mode 3 checks +0x7b9, and a set flag suppresses the corresponding retry. Status 0 queues disposition 2, statuses 1 and 2 queue cancellation reasons 10 and 9, and status 3 skips that deferral. The observed counts per layout were 15, 5, 120 and 443. There were 443 settlements, 485 resizes, 1,155 successful rests and 1,442 successful insertion replies. The other 569 replies cover 12 distinct reason tags.
- Real activation callers at 0x58f2f73 and 0x58f0aa3 call 0x44883f0, then compute TIF as two minus its result. The `ioc_prior` cases insert the asset into the u64 set at clearinghouse +0x3d0 with 0x51d1b00. After three 300-lot makers an activated 900-lot order queues its prior ID twice, forcing growth at 0x590371c. Both release-link calls are observed. A 1,100-lot order queues it once. The source mutation removing the second entry changes the direct helper sequence even when the caller reply agrees.
- In `reserve_0` and `reserve_820000`, failed reservation calls the link-release helper for the prior order. The former returns reason 3. The latter retains the earlier fill. In `band_limit` and `band_market`, resetting both fixture price words to 47,500 after placing two makers admits the first level and refuses the second. The prior release precedes the filled maker's link release. Static calls at 0x59038ba and 0x59042db distinguish the two cleanup paths.
- Affected-user reconciliation walks a B-tree in key order and filters, resizes or removes reduce-only orders. A separate sign-change set drives the stored-order walk. The added fixtures cover twelve makers per pass, thirteen participating users, a price-level tree, 66 stored triggers, builder arrays and a nonempty child list. Stale positions, cash/open-count changes, forced set membership, price changes, builder rows and sibling OID links are explicit synthetic state preparations. They do not establish an external action sequence that produces each state.

[flow.py](flow.py) records writes during the two side constructors (0x50bdcd0 / 0x50be0f0), risk (0x4486790) and settlement (0x44859a0). The two fee words at fill +0xb0 and +0x1d0 remain unwritten through construction and risk on these trades. Settlement overwrites both. Two distinct canaries inserted immediately before settlement leave the projected result unchanged. Asset 10,001 survives at +0x248 through settlement, resize and emission. [flow.json](flow.json) retains before/after values and write sites for three fills × two layouts × two implementations × two canary conditions. This focused test retains the target helpers. The full comparison also substitutes both owned cleanups.

## Paired replay and sensitivity

The engine comparison uses the interpreter in `tools/x86_115.py` and extends [whole-match-call](../RE-006-node115-whole-match-call/), [modify](../RE-006-i3915-modify-whole-call/), [trigger modification](../RE-006-i3915-trigger-modify/), [activation](../RE-006-i3915-trigger-activation/) and [trailing activation](../RE-006-i3915-trailing-activation/). Every case starts with reset fixture memory. Reference and candidate use separate worlds. The replay redirects only the selected caller entry and the engine's two cleanup calls. It checks that neither original insertion nor either replaced cleanup executes in a candidate trace. Remaining functions use #115 code, with interpreter models for heap allocation and release, libc memory routines, deterministic randomness and logging. Any logged diagnostic or unhandled operation fails this comparison.

| Suite per layout | Cases | Operations | Engine calls | Output lines |
|---|---:|---:|---:|---:|
| New directed | 59 | 458 | 296 | 10,239 |
| Stored activation | 38 | 526 | 280 | 7,492 |
| Trailing activation | 46 | 623 | 295 | 9,420 |
| Trigger modification | 35 | 530 | 171 | 5,834 |
| Modification | 38 | 537 | 322 | 5,662 |
| Standard | 85 | 790 | 647 | 10,447 |
| Total | 301 | 3,464 | 2,011 | 49,094 |

The five existing vector suites reproduce their stored bytes independently on both layouts. The new directed target transcripts are [extra.tsv](extra.tsv), with separate per-layout helper, entry, return, journal and rounding traces in [extra.jsonl](extra.jsonl). [cases.log](cases.log) records per-case operation counts, interpreter steps and both projection digests. The comparator tests the underlying records before hashing. It compares the caller's state and reply projection, pre-caller insertion results, selected live event fields, deferred IDs, ordered direct helpers excluding compiler-dependent memcpy, selected ABI inputs and outputs, allocator operation order and live allocation maps. Padding, inactive union arms, protected-user fee fields, tag-6 payload bytes from +0x29b and other unprojected values are outside the comparison. Direct memcpy counts are recorded separately.

Each original FDE reached 2,572/2,996 instructions, 222/241 conditional sites, both edges at 135 sites and 123/185 call sites. The independent symbols reached 2,199/2,528 instructions, 221/241 conditional sites, both edges at 132 sites and 128/168 call sites. These are separate profiles. Their instruction offsets are not interchangeable. The original and Rust engine instruction counts per layout were 1,491,897 and 1,151,535. These are interpreter observations, with no runtime performance claim.

Thirteen compiled edits were tested in 18 cases per layout. All 36 returned with detected differences, including changed engine replies across all eight callers. Earlier failures preserved as controls include passing zero for the tick price (reason 1 instead of 0 at price 999,999,999,999,999 and size 2^63−1) and reversing the release of original and cloned builder data (different first freed address). Other edits change priority, retry, saturation, both prior-ID paths, cancellation reasons, trigger filtering, activated remainder, settlement asset or close code. See `layouts[].source_mutations` for the first observed difference and affected caller sites. A halt does not count as a detection.

## Ownership and independent code generation

[drop.rs](drop.rs) reconstructs a 0x2a8-byte maker result and a 0xb8-byte accumulator with two address sets, 32-byte removal rows, 632-byte fills, 40-byte cancellations and a ring or tree of user-to-OID vectors. The owned set really uses `BTreeSet<[u8; 20]>`. Keeping the owning iterator's destructor as an addressable Rust item changed ThinLTO inlining. An earlier wrapper consuming the iterator produced 1,073 bytes. A direct set without the iterator item produced 866 bytes. The retained version gives 1,080 with the nested fill and pending drops compiled alongside it.

[RE-002's row-drop analysis](../RE-002-node115-p08-order-row-box-drop/) identified the String variant at index 2 of 27. Adopting that niche ordering in the independently authored result type produces the exact 195-byte drop after five GOTPCREL placements. The normal calls here narrow the earlier box interpretation. At 0x5902f39 the first output is RSP+0x7b0. A retry writes RSP+0x300 at 0x590304e. The call at 0x5903073 drops the old **stack** result. The length loaded at 0x5903078 feeds memcpy via 0x64df508 at 0x5903088. The same sequence occurs at +0x7d60. Dynamic checks confirm these slots on six retries per layout. The candidate's slot is RSP+0x760. The exceptional drop at 0x5905b0c was not exercised. [RE-007's map-owner packet](../RE-007-node115-map-owner-drops/) already registers the accumulator. This packet measures independent nested Rust ownership in the actual insertion comparison.

[drops.py](drops.py) builds twice, extracts complete ELF symbol sections and uses only emitted RELA records. For GOTPCREL, it resolves the unique GOT slots for sized free and panic-in-cleanup from relative relocations. For PLT32, it assigns the fixed callee map by Rust symbol, distinguishing the two tree iterators by the 0x148 and 0x250 internal-node sizes. Every field gets the destination or slot plus the signed addend minus the place. [drops.json](drops.json) retains original Rust section bytes, field records, writes or byte differences, control hashes and comparison results. [drops.bin](drops.bin) contains the two separately scratch-linked replay symbols in Step, Sweep order.

| Entry | Role | Bytes | RELA fields | Result after placement |
|---|---|---:|---:|---|
| 0x5948250 | Maker result | 195 | 5 | Equal |
| 0x5949730 | Sweep | 1,080 | 22 | Equal |
| 0x5242510 | Address set | 139 | 1 | Equal |
| 0x5948b60 | Pending IDs | 504 | 6 | Equal |
| 0x59480c0 | Fill vector | 194 | 6 | Equal |
| 0x5b118c0 | Fill | 185 | 4 | Equal |

All six checks compare full placed bytes without masks. Their 69 placement and corruption controls fail equality. Two 938-byte internal `dying_next` builds remain different from 0x51dc470 and 0x51dcf80. The scratch-linked comparisons differ at 795 and 799 offsets respectively. Those bodies have unresolved internal code differences even after accounting for field sizes. The assigned call destinations establish the six enclosing windows only.

Standalone comparisons use 35 maker-result cases with 47 releases and 16 accumulator cases with 924 releases. They compare release order, addresses relative to fixture base, sizes and zero flags. Both implementations reject an incorrect capacity for each owner. The fixtures use #115 set and deferred-map constructors at 0x51d3200, 0x4dcc420 and 0x4da66e0, include a wrapped queue and test 63, 64, 65 and 77 users. The pending map switches to a tree at 65 distinct users. The full replay separately substitutes six maker-result and 43 accumulator cleanups per layout.

## Remaining discrepancies

[compare.py](compare.py) compiles [engine.rs](engine.rs) twice per layout with `rustc --edition=2021 --crate-type=lib -C opt-level=3 -C panic=unwind -C codegen-units=1 --emit=obj` and adds `--cfg wide` for the second. GNU ld links at 0x8000000 with `--no-relax` and the explicit helper map. Each 13,193-byte symbol has 203 RELA fields. [objects.bin](objects.bin) and [bodies.bin](bodies.bin) retain the unlinked and linked symbol bodies in layout order. The first disagreement is byte 13 in each build. The raw disagreement bitsets in [records.json](records.json) are indexed from symbol start, little bit first, for offsets existing in both bodies. They are diagnostic only. A 2,960-byte extent gap per layout precludes an aligned identity claim.

The cleanup builds use Rust 2021, opt-level 3, unwind and overflow checks. The maker result uses a single-unit library with `--cfg step_only`. The accumulator uses a 16-unit staticlib, embedded bitcode and ThinLTO. [drops.py](drops.py) specifies the exact archive extraction, symbol and link options. None of these compiler choices establishes the original build graph.

Unresolved work includes the engine instruction and stack layout, cold assertions and diagnostics, allocation failures, exception landing paths (including 0x5947550, 0x5953470 and 0x5945b10), the two iterator bodies, helper and static-data closure, and inputs outside these fixtures. The next bounded question is which owned Rust temporaries and unwind edges account for the extra target cleanup paths and stack slots. A matching caller projection alone cannot answer it.
