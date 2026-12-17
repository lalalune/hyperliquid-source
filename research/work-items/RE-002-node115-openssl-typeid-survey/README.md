# RE-002 · Rust OpenSSL TypeId search on node 115

This is negative evidence for the three unresolved 14-byte FDEs at
0x5d00fa0, 0x5d01470 and 0x5d01480 from the
[OpenSSL vtable proof](../RE-002-node115-openssl-error-link/README.md).
It claims no new exact code or registry entries. The only target was the
Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The survey checks the whole ELF digest and uses the section table,
.rodata, .data.rel.ro and .rela.dyn. It never decodes a target instruction.
Neither the probe nor the node was run.

## Release evidence

The ELF has neither .symtab nor .debug_info. The bounded patterns in
[the scanner](survey.py) found no embedded OpenSSL crate disambiguator,
package version, Cargo file path or qualified Rust name in .rodata.
Five z_vendor paths have 14 pointer records in .data.rel.ro with a
RELATIVE relocation, the correct path length and line and column words.
There are nine distinct openssl source coordinates and one for openssl-sys.
The [report](survey.json) preserves every slot VA, path VA and coordinate.
For each package its match array follows sorted unique (file, line, column)
order, using `unwrap(` or the BIO assertion for openssl and `call_once(`
at 145:14 for openssl-sys.

The [43 archive checksums](archives.json) came from the crates.io sparse
index for [openssl](https://index.crates.io/op/en/openssl) and
[openssl-sys](https://index.crates.io/op/en/openssl-sys). The search covered
openssl 0.10.60 through 0.10.82 and openssl-sys 0.9.99 through 0.9.118.
Only 0.10.70 through 0.10.73 and 0.9.107 through 0.9.109 respectively
passed all coordinate checks. Applying the ffi dependency minimum in the
published manifest leaves all three sys versions for 0.10.70–0.10.72,
and only sys 0.9.109 for 0.10.73, or ten pairs in all. Coincident lines
remain possible. This cannot identify private edits or an exact version.

## Independent TypeIds

For each pair, Cargo resolves the [same probe](probe/src/lib.rs) against
two lock seeds and two source configurations. The published seed was
pruned by Cargo from the openssl 0.10.73 archive lock. The later seed
uses the [earlier probe lock](../RE-002-node115-openssl-error-link/probe/Cargo.lock)
with the two versions selected here. Both seeds pin 0.10.73 and 0.9.109.
The scanner changes the exact top-level pins in an isolated copy, runs
offline Cargo metadata, checks the resulting lock against
[the recorded hashes](locks.json), then builds with `--locked --offline`.
The variants directory uses the registry packages and explicit Linux
target. The vendored directory uses the native Linux target and local
Cargo patches for the same two unmodified packages under z_vendor.
Builds use Rust 1.95.0, opt-level 3, overflow checks and ThinLTO.

For each openssl rlib an independent rustc object emits all three
`TypeId::of` values. The single PC32 relocation in each complete 14-byte
probe body identifies its own 16 bytes in .rodata.cst16. The report binds
each object, unlinked method, rlib basename and constant offset. None of
the 40 ErrorStack or 40 ssl::Error constants occurred anywhere in target
.rodata. The std::io::Error control occurred exactly once at 0x451540 in
all 40 builds. Flipping the first bit of any candidate produced zero hits.
The original package identities, graph, features, compiler flags and
path configuration remain unresolved. The experiment cannot recover the
original installed native shared libraries.

## Offline replay

Use Python 3.14, pyelftools 0.33 and Rust/Cargo 1.95.0. Provide a Cargo
cache with the packages in the two seeds and the 43 archives listed in
archives.json, including the corresponding registry index entries.
The archive URL pattern is
`https://static.crates.io/crates/<package>/<package>-<version>.crate`.
Use the [verified Arch OpenSSL 3.6.5 extraction](../RE-002-node115-openssl-error-link/README.md)
with OPENSSL_DIR pointing to its usr directory. The package supplies
build headers and native library metadata only. The published crates
and native package retain their upstream terms. No upstream code or
package binaries are redistributed here.

```sh
p=research/work-items/RE-002-node115-openssl-typeid-survey
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/survey.py" --cache "$cache"
CARGO_BUILD_JOBS=2 python3 -B "$p/survey.py" --cache "$cache" --build-dir "$(mktemp -d)"
```

The first invocation checks the release coordinates and searches for the
retained values. The second regenerates every object and compares the
entire report. Both commands fail on a changed report. Use the
[offline output](offline.log) to inspect exact compiler versions, the
forty comparisons and the report digest. Local paths are abbreviated.
