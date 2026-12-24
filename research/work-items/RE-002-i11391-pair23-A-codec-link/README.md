# RE-002 #11391 · Which locked RocksDB compression inputs fit node #115?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, native-libraries dependency. Source baseline
`979e2fa219541d989738686f494d3d5c00d0d557`. The node manifest and lock,
checkpoint manifest and vendored codec sources remained unchanged through
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. All addresses below are ELF VAs.

## Result

**The current node lock selects three bundled sources that each fail a
different #115 comparison.** The alternate graph passes all three after
changing three path patches in a scratch manifest and three version lines
in its lock. The stock manifest and lock are unchanged. Both graphs pass
Cargo metadata with `--locked --offline --filter-platform x86_64-unknown-linux-gnu`.
The path is hl-node → node115-rocksdb-checkpoint → rocksdb 0.21.0 →
librocksdb-sys 0.11.0+8.1.1 → the three inputs. The selected features along
this path are the same, including static zlib and zstd legacy and zdict_builder.
This tests bundled inputs. System overrides can select other native sources.

| Input | Stock | Alternate | Exact #115 discriminator |
| --- | --- | --- | --- |
| zstd-sys | 2.2.0+zstd.1.6.0 | 2.0.13+zstd.1.5.6 | 10-byte ZSTD_versionNumber FDE at 0x620dd50 returns 10506. Stock returns 10600. |
| lz4-sys | 1.11.1+lz4-1.10.0 | 1.9.4 | 156-byte LZ4HC strategy table at 0x9862a0. Stock differs at offsets 36,48,…,144. |
| libz-sys | 1.1.33 | 1.1.22 | 6-byte NUL-terminated version argument at 0x433f30 is 1.3.1. Stock supplies 1.4 in four bytes. |

## Evidence

[links.json](links.json) preserves the complete raw observations, tool
identities, crate digests, two graph snapshots, source and object hashes,
linked ELF hashes, unresolved imports, xrefs and control outcomes.
[replay.py](replay.py) verifies the digest and the enclosing FDE bounds,
then computes every selected call or data destination from its displacement.
No masks, candidate address fitting, input bytes from the node, or execution
of captured or built images. No new registered coverage.

* Nine E8 calls in four RocksDB FDEs enter `f3 0f 1e fa b8 0a 29 00 00 c3`.
  Offsets come from [RocksDB source placement](../RE-002-node115-rocksdb-snappy-source-link/).
  With the alternate source and all other objects fixed, changing only
  Clang's `-fcf-protection` on zstd_common.c gives identical linked ELFs for
  `branch` and `full`. Both reproduce all ten bytes. The `none` and `return`
  links also agree with each other and give a six-byte function without
  ENDBR64. Both fail the complete extent test. This constrains the entry
  sequence in this experiment. The original GCC option or default and
  return protection cannot be determined from this function.
* LEAs at 0x62f3fbc and 0x62f9e2d reach the [known strategy table](../RE-002-node115-lz4hc-compression-strategies/).
  Changing only the linked LZ4 sources changes the first byte of the
  strategy field for levels 3 through 12. Version 1.10 adds lz4mid ahead
  of lz4hc and lz4opt in the enum. Counts and lengths agree throughout.
  Both links have live code references to the complete table.
* Calls at 0x5db13d3 and 0x616c62b enter [inflateInit2_](../RE-002-node115-zlib-init-callers/)
  at 0x6305810 with ESI = -14, ECX = 112 and RDX addressing the version.
  The independent [C caller](probe.c) uses the public inflateInit2 macro.
  Each linked tail jump resolves to its own inflateInit2_ implementation.
  Both preserve the two scalar arguments. The version comparison uses the
  entire string through its terminator. No aligned credit for a short string.

The three digits in each link key select zstd, LZ4 and zlib respectively.
0 selects stock, 1 selects alternate. In all eight source combinations,
each comparison passes exactly when its corresponding digit is 1. Keys
211, 311 and 411 repeat 111 with the zstd option changed to none, return
and full respectively. Only memcpy and memset remain imported in each
shared link. These links compare public native inputs and a header caller
outside the full Rust program.

## Reproduce

Run from the repository root with Python 3.12.14, pyelftools 0.33,
Capstone 5.0.7, Apple clang 21.0.0, Rust/Cargo 1.95.0 aarch64-apple-darwin
and its rust-lld 22.1.2. The pre-existing FDE index and the three
digest-pinned crates.io archives listed in links.json are required.
Use a fresh build directory for each run. All outputs remain under work/.

```sh
set -eu
p=research/work-items/RE-002-i11391-pair23-A-codec-link
cache="$HOME/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f"
out=$(mktemp -d "$PWD/work/i11391-codecs.XXXXXXXX")
for n in a b; do
  python3 -B "$p/replay.py" "$cache" "$out/$n" > "$out/$n.json"
  cmp "$out/$n.json" "$p/links.json"
  python3 -B "$p/native.py" > "$out/$n.log"
  cmp "$out/$n.log" "$p/native.log"
done
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

[offline.log](offline.log) records both runs. Cargo warned that the existing
zerocopy 0.8.66 patch was unused in both graphs. An initial development
reader requested six bytes even when the four-byte stock version ended
.rodata. It correctly failed bounds checking. The final reader stops at
the first NUL within six bytes. Different compilers or sysroots can change
the entire file hashes, operand placement or instruction selection.

The exact compilation and link argument lists are in replay.py. Both
builds use freestanding Linux x86-64 ELF objects, O3, PIC, section GC and
GNU-mode rust-lld. To compile the limited translation units without a Linux
sysroot, both use compiler memory builtins, zstd dependency guards,
LZ4 freestanding mode with stack allocation and Z_SOLO. The probes make no
claim about full library behavior or GCC equivalence. The new harness is MIT.
No upstream binaries or sources are redistributed. Zstandard BSD, LZ4 BSD
and zlib terms remain with their respective source archives.

## Independent catalogue check and limits

The shared `make catalogue-check` stopped on overlapping target windows.
[native.py](native.py) separately verifies every native-libraries code
record against its pinned source excerpt and target .text, both body hashes,
complete extents, source and evidence file pins and internal non-overlap.
[native.log](native.log) records **12,353 / 12,353 raw-equal windows**,
**7,132,888 / 7,132,888 bytes**, 48 files checked, zero normalized-only
or unmatched windows. This validates the already registered comparisons.
The new alternate link does not reproduce all these windows by itself.

These three choices are reproducing candidates. Other releases may embed
the same C code or headers. The earlier [Rust wrapper comparison](../RE-002-node115-tokio-revm-keccak/)
also distinguishes keccak-asm 0.1.9 from the source-identical 0.1.5–0.1.8
group independently of the native assembly. The original full dependency
lock, linker flags, integrated startup registrations, release ELF and global
catalogue result remain open. No gate requested.

On Linux x86-64 the next test is to build both actual node graphs with
Ubuntu GCC/G++ 13.3.0 and Rust 1.95.0. Use separate target directories,
save the native archives and link map, and compare the live witnesses,
[22 ELF properties](../RE-002-i11391-link-layout/) and
[169 startup and teardown registrations](../RE-002-node115-i11391-a/).
The scratch manifest is ready for this test after replay. The following
integrated builds were not run here.

```sh
CARGO_BUILD_JOBS=1 cargo +1.95.0 build --offline --locked --release \
  --manifest-path src/hl-node/Cargo.toml --target-dir "$out/stock"
CARGO_BUILD_JOBS=1 cargo +1.95.0 build --offline --locked --release \
  --manifest-path "$out/a/src/hl-node/Cargo.toml" --target-dir "$out/alternate"
```
