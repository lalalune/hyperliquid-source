# RE-010 #3924 · Shared class lookup from 0x52562e0 and 0x52563e0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 94c21dc5ae. Static analysis of the captured ELF only.

## Evidence and scope

The [class fallback](../RE-010-i3924-lazy-class-fallback/) left both
outgoing calls of 0x4ef4480 external. The Rust build here follows those
relocations through the concrete map used in both gates. With more than
one entry the lookup hashes a 20-byte user and probes a 96-byte row
with its key at +72. The singleton comparison in get uses the same key
offset. The extra 16-byte key in [dual.rs](dual.rs) elicits a second hash
with the same extent. Only the symbol reached by the gate counts.

| #115 ELF interval, exclusive end | Linked raw | Outside residual fields | Object CFA |
| --- | ---: | ---: | --- |
| 0x4ef4480..0x4ef4555 get | 211/213 | 209/209 | equal |
| 0x4ef4560..0x4ef46cb hash | 363/363 | 363/363 | equal |
| 0x4eff000..0x4eff13c find | 314/316 | 312/312 | equal |
| 0x4ecead0..0x4ececa7 write | 471/471 | 471/471 | equal |

The four distinct functions have 1,359/1,363 equal bytes after linking.
All 1,355 bytes outside two bounds-check operands agree. Two functions
agree raw and two require relocation checks. Both gates share these bodies.

These functions already have dependency-level evidence in the
[typed lookups](../RE-002-node115-indexmap-key-link/),
[hash calls](../RE-002-node115-indexmap-hash-calls-link/) and
[raw groups](../RE-002-node115-indexmap-raw-groups-link/).
This result connects them in one consumer. No new registration,
ownership, duplicate credit, identity or progress gate change.

## Placement and controls

* Each 248-byte object gate matches the prior target outside its seven
  recorded relocation fields. At +57 the two compiler relocations refer
  to the same get. The #115 calls at 0x5256318 and 0x5256418 also agree.
  The linker keeps only the selected dependency chain. It does not
  relink the gates or claim their other calls in this experiment.
* [layout.ld](layout.ld) places get, find and write at observed VAs.
  The hash follows get after 11 bytes of 0xcc alignment in both images.
  At +109 and +145 get calls hash and find. At +117 hash calls write.
  All three direct fields agree. The writer at 0x4ecead0 is the
  DefaultHasher method selected by the hash relocation. Keeping its
  address visible through black_box in the probe reproduces all 471 bytes.
  No instruction is patched. The probe main is never executed.
* Compiling with `--cfg fixed_inputs` removes that address use. The same
  20- and 16-byte keys now give the same first three bodies and the same
  Locations but a one-byte change at writer +35. At 0x4eceae4 the node
  subtracts the buffered count from eight in r8. The conditional move at
  0x4eceaed leaves r11 equal to the smaller of r8 and the input length.
  At 0x4eceaf1 the node compares r11 with four (49 83 fb 04). The control
  compares r8 (49 83 f8 04). With seven bytes free and three supplied,
  the two comparisons would differ. With either observed key width they
  agree for all buffered counts 1 through 7. A zero buffered count skips
  this block. This is consistent with optimization for known widths.
  Neither the original call population nor the source spelling follows
  uniquely from these bytes.
* The linker places five panic Locations by the object references.
  Three consecutive raw table Locations at 0x649eb08 have line and
  column pairs (88,9), (89,9) and (1886,29). Two others at 0x649e918
  and 0x649e948 have (762,26) and (59,35). All 120 file bytes match.
  Rust source prefix remapping uses the observed vendor paths.
  The five RELATIVE addends differ in the compact link. Each resolves
  to the exact same path contents as its node counterpart. Three
  distinct paths total 188 bytes. Names and lengths alone do not
  establish the complete dependency versions.
* Three overflow calls use 0x64df520 in both links. The two bounds
  operands at get +209 and find +299 resolve to 0x64df528 in LLD and
  0x64df620 in #115. Both import names and both node slots are checked.
  Node destinations are 0x1681da0 and 0x1680cbf respectively. Only
  these two four-byte fields are qualified. The panic functions and
  system-wide GOT order remain external. Object unwind records are
  compared to the target. The small link discards .eh_frame.
* In the earlier build the key implementation in the other crate
  led to a 355-byte hash and hashbrown 0.15.5 gave a 298-byte find.
  The consumer here defines User locally, instantiates an additional
  key width, and uses the vendored 0.15.2 source named in the raw
  panic path. These are sufficient build conditions, with no claim of
  uniqueness. Class and result type names remain inferred.

## Replay

From the repository root use Rust 1.95.0, rust-lld from that toolchain,
Python 3.12 and pyelftools 0.33. The [driver](verify.py) builds the
[locked dependencies](../RE-010-node115-agent-set-insert-core/probe/Cargo.toml)
offline and compiles both Rust files with 16 codegen units, ThinLTO,
opt-level 3 and overflow checks. It runs only independently authored
tests, including the class, flag, empty and singleton cases from the
earlier packet. Each of two fresh builds runs both configurations. The general
configuration rejects 1,374 single-bit changes across the four functions
and the alignment gap. The fixed-input control retains the earlier
903 checks and requires the exact writer mismatch. The full
[records](records-both-writers.json) include both bodies, FDE references, all placed
and observed operands and the control writer. Both runs must agree.

```sh
p=research/work-items/RE-010-i3924-class-lookup-chain
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

[records.json](records.json) is the earlier record with only the fixed-input writer (0x4ecead0 different at `+35`). It is kept unchanged.
