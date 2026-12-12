# RE-002 • Resolve all 27 outstanding URL census bodies on node #115

The target is the Linux x86-64 ELF at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The component is `foundation` and the dependency is `vendored-crates`.
This is a static source-build comparison. No node or probe binary was executed.

## Result and limits

All 27 relocation-qualified URL windows in the five cited censuses reproduce
exactly after independent placement. This changes 37,493 of 39,318 equal bytes
to 39,318 of 39,318. The two already identical functions at `0x5d026a0` and
`0x5d0a100` reproduced as controls and add zero new credit. The census
denominator for this packet is therefore 29 URL functions, 40,515 bytes.
The windows span addresses from `0x5d023a0` through `0x5d0ca35` with gaps.
The output omits the gaps and both prior matches.

The comparison establishes complete FDE matches for this cohort. It leaves
open the original feature graph, the identity of shared code across releases,
other monomorphizations, helper internals, non-code sections and the complete
ELF. In particular, one IDNA callee uses the exact address and FDE digest from
wave 19. The probe's own IDNA callee is shorter. No helper placement alone
receives byte credit. A next step is to reconstruct additional FDEs between
these windows from the same retained codegen units.

## Locked public-source probe

`probe` is an independent compilation fixture. Cargo resolved its lock by
pruning the local `rt_cli_regex_par_crypto` lock from
`RE-002-node115-rust-tls-runtime-census` with `cargo +1.95.0 build --offline
--release --target x86_64-unknown-linux-gnu`. The committed result pins the
public archives and checksums. URL 2.5.4 has SHA-256
`32f8b686cadd1473f4bd0117a5d28d36b1ade384ea9b5069a1c40aefed7fda60`.
The URL, IDNA 1.0.3 and percent-encoding 2.3.1 archives carry the same MIT
text in `URL-LICENSE`. `ICU-LICENSE` preserves the ICU 1.5 notice.
The probe uses the same Rust 1.95.0 release profile as the earlier ThinLTO
censuses, overflow checks, opt-level 3 and tikv-jemallocator 0.6.0. The script
remaps the two public source prefixes to observed vendored pathname strings.
`offline.log` records the clean locked build and raw replay output. Its local
probe path is abbreviated. A second independent target directory and Cargo
home yielded the same comparison and code hashes.

Run from the repository root with Python 3.14, pyelftools 0.33 and a populated
Cargo registry cache. If needed, populate only the pinned archives first with
`cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/probe/Cargo.toml"`.

```sh
p=research/work-items/RE-002-node115-url-source-link
export CARGO_TARGET_DIR="$(mktemp -d)"
export CARGO_BUILD_JOBS=5
sh "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier defaults to exact output comparison. To emit independent copies,
add `--output-dir` and an existing directory. The code hash is
`d0bb54cc3da8facc6e00bf611272f76e82f9481cf970a4ab29ff1c2c15a40846`.
The JSON hash is
`03d28c7bd4283bbf7e45dd67cebe65bc2d25c17bc9ca34875d2659318e88b9ac`.

## What determines each field

* `linked-comparison.json` records all five original census file hashes, row
  indexes, IDs, source hashes, complete target FDEs and resulting code hashes.
  The object sections match the census source SHA-256 values before linking.
  The verifier uses in-build symbol identities. Printed labels omit unstable
  Rust and LLVM disambiguators.
* The first three URL codegen units contain 79 source locations and two
  vtables with five function pointers. Their entire raw RELRO sequence occurs
  once at `[0x64c76c0,0x64c7e78)`. Every filename pointer, offset, length,
  line and column or vtable function is checked separately against ELF
  RELATIVE records. This distinguishes the two identical source locations for
  lib.rs line 2858. The host parser also references eight IDNA descriptors
  whose child sections total 114,213 independently matched ICU data bytes.
* Three ordered literal groups use unique full concatenations. This locates
  short punctuation, repeated assertions, the percent table and its adjacent
  bounds message. Eight switch tables have 352 cells rebuilt from source
  edges and matched in full. Merged strings use both NUL boundaries before
  the aligned literal pool. Four-byte and 16-byte constants must occur once
  within the aligned range bounded by independently unique compiler constants
  of their own width. In particular `file` uses the four-byte pool between
  the demangler's `for<`, `u128` and `i128` anchors. A 16-byte zero-padded
  copy at `0x450580` fails the parse_query comparison.
* Direct and GOT calls use whole known FDEs, dynamic symbols, ordered PLT
  imports, source helper shapes or the previously matched jemalloc source.
  A helper shape skips only its source-declared four-byte relocation fields.
  Scope for URL-local shapes runs from the first URL row to the verified UTF-8
  fallback at `0x5d0de50`. The nine matching allocator grow_one shapes reduce
  to one when bracketed by the same ICU codegen unit's Char16TrieIterator
  next16 and finish_grow bodies in linked section order. The alloc split_off
  helper is rebuilt separately to distinguish three possible GOT callees.
* The linker applies 228 PC32, 125 PLT32 and 241 GOTPCREL fields using
  `S + A - P`. The final complete byte comparison has zero masks. Each
  upgraded function also rejects a deliberately shifted first destination.
  Every control offset and incorrect code hash is retained. The earlier
  alternative fixture seeded from `thinlto-std-vendor-census/sv1` used
  idna_adapter 1.2.2 with ICU 2.4 and produced a 1,930-byte Host::parse,
  short of the 2,115-byte FDE. With idna_adapter 1.2.0 and ICU 1.5 the
  complete parser reproduces.
