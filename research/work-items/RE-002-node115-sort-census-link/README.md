# RE-002 · Rust core sorting across the earlier dependency censuses

How many earlier Rust sort bodies can the independently compiled
[collections harness](../RE-002-node115-collections-monomorph-census/harness)
reproduce after linking? The [independent placements](linked-comparison.json)
give 158,099/158,099 equal bytes across 186 complete FDEs. This is
Foundation dependency evidence for Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
at baseline `1be086991fa0c2cfed7c72961074473ba3140f56`.

| Independent binding | Whole FDEs | Equal before | Equal after |
| --- | ---: | ---: | ---: |
| Named imports and the sysroot panic helper | 112 | 130,930 | 133,099 |
| Recursive median pivot | 67 | 13,477 | 14,552 |
| Separate quicksort caller | 2 | 3,372 | 3,420 |
| Single complete small-sort helper placement | 5 | 6,801 | 7,028 |
| Total | 186 | 154,580 | 158,099 |

## Inputs and scope

The [replay](rebuild.py) scans relocation-bearing rust-core entries for
median3_rec, small sorts, drift::sort and quicksort in seven packets.
Their names and full census hashes are recorded in the comparison.
The independent results cover 80 IDs from Rust vendor Wave 8, 60 from
vendor Wave 7, 14 from vendor Wave 5, 30 from ThinLTO Wave 4 and two
from ThinLTO Wave 3. ThinLTO Wave 2 and the Rust TLS/runtime census
contribute additional finite-search results. Wave 20 is outside this
cohort.

The earlier records supply full FDE extents, target hashes, original
compiler bytes and relocation geometry. The independent objects must
reproduce a complete original compiler section with the same method name
and SHA-256 and the same field offsets, kinds and addends. The replay
retains each original symbol and all byte-compatible compiled alternatives.
These results do not establish the application's original generic types.

## Binding rules and controls

* ELF imports locate memcmp, memcpy and the _Unwind_Resume PLT stub.
  The [first sort replay](../RE-002-node115-core-sort-link/rebuild.py)
  independently verifies the single panic_on_ord_violation helper and
  its unique GOT relocation.
* Each of 67 median3_rec sections has three PLT32 relocations to its
  own compiler symbol. The FDE start supplies all three addresses.
* Two separate, uncredited quicksort callers reproduce their own full
  templates outside the original compiler relocation fields. Their direct
  edges back to drift and their entries in the GOT predict all four
  quicksort references for each drift function. Both directions must
  name the same compiler pair.
* The [section index reader](../RE-002-node115-sort-reverse-link/rebuild.py)
  resolves local helper names from STT_SECTION references. The replay
  places each compiled sort4_stable and sort8_stable helper over every
  same-length .text FDE. For five callers all eligible compiler aliases
  give one distinct linked body. For another 15, identifying the binding
  requires comparing multiple placements to the target.

Every field starts at zero in the object and receives the x86-64
GOTPCREL or PLT32 value computed from its independently established
address, −4 addend and field VA. No field is masked in the final
comparison. Redirecting a reference to a different slot, function or
helper fails all 186 independent comparisons and changes 1,581 bytes.

The [finite-search results](finite-comparison.json) are separate.
Across 59 distinct trials, 15 more callers agree at all 18,465 bytes,
up from 18,071 unlinked positions. The wrong-binding controls alter 92
bytes. These results receive no independent placement credit. Of all
281 original candidate records, 78 lack a complete same-method source
section in this build and two remain held out as witnesses. Their IDs
are retained. The original call graph, unrepresented specializations
and whole-ELF link remain open.

## Replay

The [linked source](linked-code.bin) and [search source](finite-code.bin)
use original census IDs, archive offsets, lengths and SHA-256 digests.
Both source archives retain the [Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
Rust 1.95.0, LLVM 22.1.2, x86_64-unknown-linux-gnu, ThinLTO, optimization
level 3, overflow checks and offline locked Cargo were used. No captured
program was executed.

```sh
packet=research/work-items/RE-002-node115-sort-census-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_thinlto_wave2_census_115 tests.test_thinlto_wave3_census_115 tests.test_thinlto_wave4_census_115 tests.test_rust_vendor_wave5_census_115 tests.test_rust_vendor_wave7_census_115 tests.test_rust_vendor_wave8_census_115 tests.test_rust_tls_runtime_census_115 -v
```

The original collection build's saved x86_64-unknown-linux-gnu/release/deps
directory can be reused via `--deps`. Expected SHA-256 output follows.

```text
5378c51392ca6807e85e66fa20c136bd9c7f16a9aee24ddb333bbec52b76f608  linked-code.bin
f613f5ad026549803de47dd4d764cc9a35e4daa8efa6626f6251faa05a915188  linked-comparison.json
1283606772bc49d6a329e8d3fbeda6bcbe17bebf8614acbd5a9a88de5955bf9f  finite-code.bin
0ba45791b972f36aeec29e3b18b92368abbf0ba30269df40c0efe9f9370bd426  finite-comparison.json
```
