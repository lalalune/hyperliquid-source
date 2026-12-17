# RE-002 · Node 115 Rust dependency references after ThinLTO

Linux x86-64 node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static evidence only. Can external calls in the five ThinLTO censuses be
linked without taking the operands from the functions being compared?

## Inputs and observations

The baseline is the registry at `187948841a92345f85c6771c61c1c3f9aa089de7`
(SHA-256 `501ba1f3b268e61a3487461018485b858ad19c9a0345588bd7c3bbbb3267e2c4`).
The five original censuses and their compiler inputs, locks, licenses and
negative results remain in place. Record numbers concatenate std-vendor,
wave2, wave3, wave4 and wave5 in that order. The output also stores each
original wave and index. All 3,423 complete sections from 541 objects
must reproduce the compiler body, symbol size and relocation geometry.
The 1,621 already exact ranges can only serve as references. Three
previously changed partial candidates and 26 ranges reserved for independent
placements are excluded by ID in the report.

For 1,773 remaining ranges, collect only named external undefined NOTYPE
symbols for GOTPCREL or PLT32 from the compiler. Resolve 149 unique keys
using the allocator, unwind PLT, dynamic GOT and independently checked
sysroot references. Reject a reference that falls in the comparison set.
For a further 28 Rust v0 GOTPCREL names, read signed displacements from
**previously linked source files** only after validating each complete
peer against its separate FDE and target digest. Require two or more
distinct peer functions, unanimous destination and a dynamic GOT relocation
at that address. These addresses are inferred link placements for this
target. The tests check each of these peer operands independently.

An exploratory rule allowing legacy mangled names and direct calls
predicted wrong fields in RawVec reserve (5), B-tree handle (3), B-tree
removal (2) and Arc drop (1). Those symbol classes have no peer fallback.
We keep those failed predictions out of the linked result. The rule was
selected after this exploratory comparison. This is no blind validation
of the symbol classes or proof of a unique build.

## Comparison

Finish the placement plan before reading the comparison functions. For
each selected zero field write signed little-endian S + A - P, preserving
the object addend (including -5). Keep only the untouched relocation fields
as masks. Reject wrong FDEs, mismatches outside those fields, or a shifted
resolved operand hidden by any remaining mask.

| Input | Changed functions | Fields linked | Additional equal bytes | Fully equal FDEs | Fully equal bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| std-vendor | 281 | 2,011 | 7,171 | 13 | 1,606 |
| wave2 | 430 | 2,513 | 9,815 | 7 | 1,921 |
| wave3 | 163 | 910 | 3,587 | 5 | 1,157 |
| wave4 | 608 | 3,199 | 12,569 | 3 | 912 |
| wave5 | 85 | 551 | 2,199 | 0 | 0 |
| Total | 1,567 | 9,184 | 35,341 | 28 | 5,596 |

The 28 full matches comprise 22 vendored functions and six rust-core
functions. Raw agreement over changed functions rises from 793,162 to
828,503 of 870,026 bytes. Another 206 functions have no eligible field.
The 1,539 partial results retain 11,261 relocations. Helpers, data,
compiler revision uniqueness, original build flags and linkage of the full
ELF remain open. This does not identify any runtime shared library file.

## Replay

From the repository root use rustc 1.95.0 and the ten existing locked
harnesses. The OpenSSL crate failed to compile with the active system
headers due to three X509 pointer type mismatches. The locally cached
3.6.5 package below supplies compatible headers for the harnesses only.
The comparison uses the existing post-ThinLTO object directory or its
reproduction. No captured executable is run.

```bash
set -e
archive=/var/cache/pacman/pkg/openssl-3.6.5-1-x86_64.pkg.tar.zst
echo "be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc  $archive" | sha256sum -c -
mkdir -p work/w4/openssl59
bsdtar -xf "$archive" -C work/w4/openssl59 usr/include usr/lib
export OPENSSL_DIR="$PWD/work/w4/openssl59/usr"
export CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR="$PWD/work/w4/clean59" RUSTFLAGS="-C save-temps"
for m in research/work-items/RE-002-node115-thinlto-{std-vendor,wave2,wave3,wave5}-census/*/Cargo.toml;do
 echo "$m"
 nice -n 10 cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$m"
done
git show 187948841a92345f85c6771c61c1c3f9aa089de7:research/byte-windows.json > work/w4/base.json
p=research/work-items/RE-002-node115-thinlto-external-slots-link
python3 -B "$p/rebuild.py" --registry work/w4/base.json \
  --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q --tb=short -vv tests/test_thinlto_{external_slots,std_vendor_census,wave2_census,wave3_census,wave4_census,wave5_census}_115.py
```

Use `--deps` for an existing matching collections harness release/deps
directory. Without it the harness rebuilds in a temporary directory.
`--output` writes to a new directory. The default compares the four
exports byte for byte. The registry keeps each prior candidate, with its
original mask, and selects only the outstanding fields of the new source.
