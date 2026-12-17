# RE-012 #3921 · Spot metadata and deployment response cleanup

Component `info-api`, Linux x86-64 node #115, `artifacts/node/115/hl-node`
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a2c025de98ab6082337614eefe1edb551c087330`. Can Rust reproduce three
deployment vector offsets, the element drop and spot metadata cleanup?
Static analysis only. Query names follow the [query map](../RE-015-node115-info-api-query-map/).
The [census](census.json) pins the reader and Rust sources, raw object bytes,
relocations, target hashes, direct incoming sites, FDEs and CFI.

## Observations

Whole .text FDEs in ELF virtual addresses, exclusive ends. Incoming sites
are scoped to the selected callers, without assuming exclusive ownership.

| Target | Incoming call sites | Equal before placement | Fields | Equal after |
|---|---|---:|---:|---:|
| 0x29ef790..0x29ef887 | 0x2a49c57, 0x2a49c69 | 231 | 4 | 247 |
| 0x29e8250..0x29e82b6 | 0x2a5c1ff | 94 | 2 | 102 |
| 0x29e3e60..0x29e3ec6 | 0x2a5c265 | 94 | 2 | 102 |
| 0x2ac7ee0..0x2ac7f45 | 0x2a5c214, 0x2a5c229 | 93 | 2 | 101 |
| 0x2311400..0x23114bd | 0x29e8273, 0x29e3e83, 0x29f1403, 0x2ac7f03, 0x2315423, 0x237a175, 0x237a195 | 161 | 7 | 189 |

The two edges from 0x2a49610 lead to one destructor. The first loop
advances 56 bytes per element, testing capacity at +0. The second advances
168 bytes and tests +0 for zero and +24 and +48 for nonpositive values.
Each loop skips an empty range independently of its backing allocation.

The cleanup paths from 0x2a5b8c0 access capacity, pointer and length at
+72/+80/+88, +56/+64/+72 or +0/+8/+16. All four callees (including 0x29f13e0)
advance 216 bytes per row. The shared row function checks capacity words
in the order +16, +168, +48, +72, +96, +120, +144. It skips nonpositive
values at +168 and zero elsewhere. Release sizes scale by 1, 1, 8, 1,
32, 16 and 20 respectively. The last release is a tail jump.

Both calls at 0x2a5ba85 and 0x2a5bcd9 reach the [spot metadata
collector](../RE-001-node115-loc-edge-237a13c/) at 0x2379dc0. It allocates
0x360 bytes for four rows and copies 0xd8 bytes for the first row. Its
cleanup paths call the row function directly or call the plain vector
twin 0x2315400 at 0x237a17d and 0x237a1aa. This independently ties the
same row stride to construction and to destruction.

## Inference and checks

The [MIT model](src/main.rs) uses owned strings, optional strings and
vectors, a 16-byte timing prefix and opaque non-owning data. Rust layout
moves the optional buffer past five subsequent fields while preserving
declaration order for destruction. Compile-time assertions constrain the
offsets and strides. Names, element meanings, text encoding and prefix
contents remain inferred. An exploratory 16-codegen-unit probe emitted
275 bytes for metadata and 195 for the prefixed deployment instead of
247 and 102. The single-unit build reproduces the short capacity tests
and omits the extra deployment cleanup path. This is a build witness,
without a claim about the original profile.

Two clean builds agree on [bodies.bin](bodies.bin) and the census.
673/741 bytes agree before placement. The only differences are 14
GOTPCREL references to the allocator slot 0x64df4a0 and three PLT32
references to the row function. The reader uses the actual compiler
records with S + A − P, A = −4 and target-informed symbol addresses.
It checks the slot's RELATIVE addend 0x635de30. The five bodies match
without masks after placement. Linked CFI programs agree byte for byte,
with no LSDA in either image. Each comparison rejects a one-byte shift,
a bit flip at each position and +1 on each destination. Substituting
the unprefixed layout at 0x29e8250 changes only bytes 14, 18 and 55.
Using the prefixed status at 0x29e4a60 changes 36 bytes.

Three new comparisons enter the Info API shard (348/392 bytes before
placement, 11 fields, 392/392 after placement). During integration,
8095ecc2c5 registered 0x29e8250 in dep-rust-core-drop-glue.json and
bc92932df2 registered 0x29ef790 in fp-info-api.json. The reader retains
both independent comparisons and skips them in build_delta.

Eleven further FDEs (1,300 bytes) are checked without allocation. These
include 0x2315400, the unwrapped deployment twin at 0x29f13e0, three exchangeStatus
paths, and three paths each for leadingVaults and extraAgents. The
[wave 2 comparisons](../RE-002-i3929-harness-same-extent-wave2/census.json)
at records 323 and 325 left 0x29e7670 and 0x29e8ff0 unmatched. Using
48-byte rows with the buffer at +0 and 64-byte rows with the buffer at
+16 respectively reproduces both prefixed loops and all four unprefixed
peers. The existing records are preserved.

No vtable is referenced in these bodies. Allocator internals, CIE
equivalence, integrated linking, normal producers and complete component
ownership remain open. No gate requested. Next compare the construction
of the 216-byte rows in the 0x2a5b8c0 query path.

## Reproduce

From the repository root on Linux x86-64 with locked crates cached,
rustc 1.95.0 (LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools
0.33. Use fresh build directories. No executable is run from either
build or capture. See [offline.log](offline.log).

```sh
p=research/work-items/RE-012-info-response-vectors-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fmt --check --manifest-path "$p/Cargo.toml"
for d in work/n9c work/n9d; do
  CARGO_TARGET_DIR="$PWD/$d" cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" -j 5 --locked --release --offline -- -C save-temps
  python3 -B "$p/census.py" "$d"
done
python3 -B -m unittest tests.test_register_census_delta tests.test_info_api_query_map_115 tests.test_info_api_i3921_handlers_and_ownership_115
make verify catalogue-check
```
