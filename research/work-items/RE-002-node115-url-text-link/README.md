# RE-002 • Continuous URL code and compiler helpers for #115

The independent release build reproduces **48,976 consecutive bytes** at
`[0x5d01f00, 0x5d0de50)`, SHA-256
`04b1a503ae306e86fabbcc8eed22e78c1faec6bf11349c4c9f3f4fa3f23cd0c9`.
The target is Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is an offline source comparison for `foundation`. No captured node or
probe binary was run.

## Counted windows

The interval starts at the first URL query helper after the 821-byte Unicode
width function. It ends at the [UTF-8 fallback](../RE-002-node115-utf8-want-link/README.md).
The target .eh_frame records establish 57 complete nonoverlapping .text
FDEs, 48,586 code bytes. The source object's section alignments and rust-lld
supply exactly 390 further bytes of padding. All 57 functions were linked
again from this expanded probe. The source and target compare with no masks.

| Outcome | FDEs | Code bytes |
| --- | ---: | ---: |
| No intersecting window in the pinned registry | 15 | 3,520 |
| Other registered windows upgraded to raw equality | 8 | 3,462 |
| [Earlier URL packet](../RE-002-node115-url-source-link/README.md) upgrades | 27 | 39,318 |
| Previously identical windows | 7 | 2,286 |

Only the first two rows enter `records` and the compact `linked-code.bin`.
The other 34 entries in `previously_covered` document overlap. The registry
was extracted from commit `230b8c90b297dc71bcf1104d96d5a42bc6e7750f`.
Each URL-text record provides its ID, complete extent, component, dependency,
source codegen unit, section, symbol, FDE location, hashes and relocation
fields. The larger `linked-text.bin` covers the entire interval with padding.
Compute its file offsets by subtracting `0x5d01f00` from each start address.
The per-record `image_offset` refers to the verifier's transient unpadded
57-body image and `offset` refers to the compact 23-body file.

The new vendor functions are take_fragment, query_pairs_mut,
restore_already_parsed_fragment and the Debug and Display implementations for
ParseError. Other additions are Rust core and alloc helpers including two
independent string writer copies. The original Wave 14 serde_json templates
at `0x5d025a0` and `0x5d0cb50` have identical unlinked bytes to the two
alloc::String write_str sections. The two distinct source fmt::Write vtables
place each write_str together with its own drop and write_char entries.
This supports attributing both to rust-alloc while preserving the old IDs
and candidate history. Shared byte patterns alone cannot distinguish these
instantiations.

## Independent evidence

The earlier URL probe did not exercise query mutation or both formatting
traits. The new fixture uses those public APIs with the same locked
URL 2.5.4, form_urlencoded 1.2.1, IDNA 1.0.3, idna_adapter 1.2.0 and
tikv-jemallocator 0.6.0 sources. Cargo.lock retains exact archive hashes.
The earlier packet preserves the [rust-url MIT notice](../RE-002-node115-url-source-link/URL-LICENSE)
and [ICU license](../RE-002-node115-url-source-link/ICU-LICENSE). The source
files and lock are for a bounded comparison fixture. They do not establish
the historical node manifest.

1. The selected source sections in `LIVE` are ordered by compilation unit
   and section number. Starting at the lower boundary, each next address
   follows solely from the preceding length and source alignment. One
   cold section starts immediately at `0x5d0d2bf` with alignment 1. Each
   proposed start and end must agree with the target FDE and all earlier
   URL placements must be unchanged.
2. The live RELRO sequence is unique at `[0x64c7610,0x64c7f28)`. The
   verifier checks 89 complete location tuples and 11 function pointers.
   This includes form_urlencoded/src/lib.rs line 224 column 13, two writer
   vtables, the parse-error Debug pointer and both assertion formatters.
3. Five complete ordered literal groups place short strings. The ParseError
   Debug table follows the first group with 8-byte alignment. Every one of
   ten lengths and relative references must agree. The two merged variant
   strings are tested as complete source-built data table alternatives.
   The Display table is separately linked against its own code section.
4. Four integer-format literals have duplicate occurrences. Two disjoint
   sysroot Debug functions, each uniquely located on non-relocation bytes,
   are independently relinked for the full Cartesian product of read-only
   occurrences and the unique pad_integral GOT slot. Both complete functions
   must agree on all four addresses. The URL linker resolves other imports,
   sysroot and allocation helpers, switch tables and IDNA data as documented
   in the earlier packet. No target instruction operands are used as input.
5. All 728 source fields are linked with `S + A - P`. The new and upgraded
   bodies contain 119 fields. For each function with fields, shifting the
   first destination by one must break complete equality. For three
   relocation-free functions a one-bit corruption must fail. The code retains
   the per-body control hashes. The final 57-section rust-lld image must also
   compare equal end to end through the next 16-byte boundary.

## Offline replay

See [the clean build and replay log](offline.log) for versions and raw
comparison output. Its local probe path is abbreviated. Two isolated builds
reproduced all three hashes. With the pinned crates cached, Python 3.14,
pyelftools 0.33, GNU as and Rust 1.95.0 installed, run from the repository
root. Fetching the pinned archives with Cargo is only necessary for a cold
cache. Keep the historical registry in a transient file.

```sh
p=research/work-items/RE-002-node115-url-text-link
export CARGO_TARGET_DIR="$(mktemp -d)"
export CARGO_BUILD_JOBS=6
git show 230b8c90b297dc71bcf1104d96d5a42bc6e7750f:research/byte-windows.json > "$CARGO_TARGET_DIR/base.json"
sh "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$CARGO_TARGET_DIR/base.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier defaults to comparing committed output. For an independent
copy, add `--output-dir` with an existing directory. All comparisons are
static. The SHA-bound evidence covers this interval only. Other callers,
unwind records as source output, complete library provenance and whole-ELF
equivalence remain open. The adjacent Unicode-width function is a separate
candidate for extending this interval downward.

The original serialization census identified the placement at 0x5d025a0
as a second interval claim. Only the 15 new functions claim new extents.
The eight updates now use the original IDs plus lengths and the verifier
checks previous bounds and hashes before emitting each update. The first
two clean builds and the revised report have identical code and text
hashes. The log retains the earlier metadata hash.
