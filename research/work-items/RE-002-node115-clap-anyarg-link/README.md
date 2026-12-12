# RE-002 · clap AnyArg trait methods and adjacent formatters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked methods](linked-code.bin) match 3,755 of 3,755 bytes
in 199 complete FDEs. The compiler output agreed in 3,673 positions
before linkage. The [19 aligned runs](linked-text.bin) cover 5,120
bytes, including 1,365 bytes of linker padding. Only complete method
bodies count toward the denominator.

| Dependency | New FDEs | Added bytes | Upgraded FDEs | Upgraded bytes |
| --- | ---: | ---: | ---: | ---: |
| vendored-crates, clap 2.34.0 | 188 | 3,111 | 5 | 525 |
| rust-core | 5 | 99 | 0 | 0 |
| rust-alloc | 1 | 20 | 0 | 0 |
| Total | 194 | 3,230 | 5 | 525 |

## Placements and aliases

* The [verifier](rebuild.py) checks ten 248-byte AnyArg vtables,
  three extended 272-byte tables and three 32-byte DispOrder tables.
  All 392 relocated pointers are accounted for. Method pointers are
  checked against complete compiler section extents and all bytes
  outside relocation fields. The three extended tables also point to
  the checked DispOrder tables. Each as_base method names the copy of
  the ordinary table that has the same 29 method pointers.
* The [report](linked-comparison.json) includes six more valid
  assignments of the ordinary tables to duplicate compiler units.
  Source names in the records include equivalent specializations.
  The same_raw groups retain IDs, starts, sizes, offsets and linked
  hashes for 185 bodies in 40 groups. Each target interval receives
  at most one row, even if many independent slots point to it.
  Aliased trait names cannot uniquely establish the retained symbols.
  The 21 prior exact methods are excluded. The PosBuilder Display
  method at 0x1675ad0 remains a separately measured dependency.
* The three set methods reference separate copies of the same 80
  bytes of setting masks. Neighboring literals and the quicksort
  assertion locate each copy. The three [is_set jump tables](linked-jump.bin)
  use all 60 compiler addends. Position 0x166f330 belongs to
  OptBuilder, a correction to the earlier ambiguous PosBuilder label.
  Its adjacent aliases method fixes the role. The PosBuilder copy at
  0x16760f0 follows the standard I/O error conversion. The FlagBuilder
  copy at 0x165ccd0 has a different source hash.
* App Display and App::set use neighboring Display shims, the 55-byte
  error descriptor and a unique app/mod.rs coordinate. Six Display
  methods are checked at their positions in aligned source groups.
  The two 16-byte forwarding copies and the two 26-byte source
  specializations cannot be distinguished using instruction bytes.

## Controls and replay

All 184 sections without relocation fields fail a first-byte mutation.
All 21 field shifts in the remaining 15 methods, 18 alternate
placements, 60 switch entry mutations and 199 one-byte shifts fail.
The final comparisons use no masks. No target instruction operand
supplies a value. These checks do not establish a full original
compiler graph or whole-ELF equivalence. Neither the node nor the
probe was run.

The [paired offline logs](offline.log) use the same two independent
clap builds as the [quicksort replay](../RE-002-node115-clap-quicksort-link/README.md).
That packet preserves the Rust 1.95.0 and clap 2.34.0 build settings,
[license](../RE-002-node115-clap-quicksort-link/clap-LICENSE-MIT)
and source digests. Cache the locked archives before replay. Use
Linux x86-64, Rust 1.95.0 with LLD, GNU as, Python, Capstone 5.0.7
and pyelftools 0.33.

```sh
p=research/work-items/RE-002-node115-clap-anyarg-link
quick=research/work-items/RE-002-node115-clap-quicksort-link
codec=research/work-items/RE-002-node115-const-codecs-link
base=research/work-items/RE-002-node115-tokio-runtime-link
rayon=research/work-items/RE-002-node115-rayon-link
assert=research/work-items/RE-002-node115-std-assert-link
fmt=research/work-items/RE-002-node115-std-formatters-link
float=research/work-items/RE-002-node115-std-float-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show e1cf3043beafed90ffe62bb7c58b364054d95124:research/byte-windows.json > "$d/latest.json"
git show 0e0b4904e08c1a4c2e4fbf9f9c8dfb1675307a8f:research/byte-windows.json > "$d/clap-ledger.json"
bash "$base/compile.sh"
bash "$rayon/compile.sh"
bash "$assert/compile.sh"
bash "$fmt/compile.sh"
bash "$float/compile.sh"
bash "$codec/compile.sh"
python3 -B "$quick/compile.py" "$d/clap"
python3 -B "$p/rebuild.py" --clap-ledger "$d/clap-ledger.json" --clap-dir "$d/clap/target/release/deps" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
