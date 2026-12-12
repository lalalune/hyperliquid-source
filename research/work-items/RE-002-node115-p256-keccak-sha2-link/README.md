# RE-002 · P-256, Keccak and SHA-2 in node #115

All **15,530 bytes in 11 complete FDEs** match, with no masks. The target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The reference checkout was `1be086991fa0c2cfed7c72961074473ba3140f56`. The node is only read by the offline comparison.

| Code | FDEs | Linked bytes |
| --- | ---: | ---: |
| P-256 field and scalar operations | 4 | 8,285 |
| SHA-512 AVX2 compression and SHA-256 x86 block processing | 2 | 3,954 |
| Keccak permutation, update and finalize | 3 | 3,241 |
| Rust core overflow helpers used by SHA-512 and Keccak | 2 | 50 |

The ten prior windows had 15,152 of 15,505 matching raw bytes. Their unlinked source hashes agree with the [vendor](../RE-002-node115-vendor-census/census.json), [overflow](../RE-002-node115-vendor-overflow-census/census.json), [ThinLTO](../RE-002-node115-thinlto-std-vendor-census/census.json) and [standard library](../RE-002-node115-std-census/census.json) censuses. The 25-byte subtraction overflow helper at 0x1681e40 is newly identified. The [report](linked-comparison.json) records every function, linked and unlinked hash, original source symbol, placement, control and offset in the [linked archive](linked-code.bin).

## Source and binding evidence

The source builds use the existing locked [sv1](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock) and [sv2](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock) manifests. The compiled inputs are [p256 0.13.2](P256-LICENSE-MIT), [crypto-bigint 0.5.5](BIGINT-LICENSE-MIT), [subtle 2.6.1](SUBTLE-LICENSE), [tiny-keccak 2.0.2](KECCAK-LICENSE), [sha2 0.9.9](SHA2-LICENSE-MIT) and [Rust 1.95.0 libcore](RUST-LICENSE-MIT). Cargo checks locked checksums. The replay also checks the libcore archive digest and uses the ELF readers in the [BN254 replay](../RE-002-node115-ark-bn254-link/rebuild.py).

* The P-256 field multiplier, wide multiplication and scalar reduction helpers each have one full relocation-free FDE match. The 11-byte `subtle::black_box` helper occurs twice, at 0x168be60 and 0x5cae3f0. The nearest copy hypothesis failed for the P-256 square root. The earlier copy's RELATIVE GOT slot at 0x64e0bb0 satisfies all seven references in the square root and scalar inversion routines. The second slot at 0x64e2008 is retained as a control. These helper searches add no coverage.
* The SHA-2 objects supply the 640-byte SHA-512 table and the small vectors. The first naturally aligned occurrence resolves each 16-byte vector. Larger values require unique matches. The two SHA-512 source locations use `z_vendor/sha2-0.9.9/src/sha512/x86.rs` at lines 131 and 169. The Keccak source contains a 192-byte round constant table and a 40-byte assertion string. Its ten source locations refer to `z_vendor/tiny-keccak/src/lib.rs`. Each compiled source suffix, line and column is matched against the vendor path and the RELATIVE pointer at the start of its 24-byte location record.
* The replay obtains `memcpy` from its named GLOB_DAT and verifies four Rust panic and indexing helpers against the standard-library census. Each overflow helper is linked at candidate GOT-referenced FDEs of exactly 25 bytes, using the compiled overflow message and the independently bound `panic_fmt` slot. Each matches exactly once. The libcore aliases `overflow_panic::add` and `overflow_panic::sub` have the same source instruction and relocation pairs as the respective `panic_const` symbols. The linked Keccak permutation is verified before it supplies a GOT target for the update and finalize routines.

The replay resolves 61 PC32 fields, 44 GOTPCREL fields and one PLT32 field. All start at zero in the source. The signed displacement is the independently obtained destination plus the relocation addend minus the field address. The measured operands are used only for final comparisons.

## Controls and limits

Changing each field to its second candidate or moving a single-candidate destination by eight bytes causes all 11 FDEs to fail, with 162 differing bytes. An initial `sha2 0.10.9` build with `CARGO_PROFILE_RELEASE_LTO=off` yielded a 3,012-byte SHA-512 candidate, SHA-256 `428c1ed18e872302334a292671355383f4b235098c9592f5fdc44abf5b4e9f1e`, exceeding the target by 14 bytes. Using `CARGO_PROFILE_RELEASE_LTO=false` yielded the same 2,998-byte unlinked body for 0.10.9 and 0.9.9. The latter version also agrees with the two recorded source paths. The placement evidence does not establish a unique historical build graph. Other functions and whole-node equivalence remain open.

## Reproduction

Use rustc 1.95.0 x86_64-unknown-linux-gnu, GNU ar, Python 3.14.8, pyelftools 0.33 and the offline Cargo cache. The first build can reuse the BN254 target directory. From the repository root run

```sh
packet=research/work-items/RE-002-node115-p256-keccak-sha2-link
h=research/work-items/RE-002-node115-thinlto-std-vendor-census
sv2="$PWD/work/ark-bn254-link"
sha="$PWD/work/sha2-099"
triple=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --manifest-path "$h/sv2/Cargo.toml" --target "$triple" --target-dir "$sv2" -j 4
CARGO_PROFILE_RELEASE_LTO=false cargo +1.95.0 build --offline --locked --release \
  --manifest-path "$h/sv1/Cargo.toml" --package sha2@0.9.9 --target "$triple" --target-dir "$sha" -j 3
python3 -B "$packet/rebuild.py" "$sv2/$triple/release/deps" "$sha/$triple/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Two replays using the same fresh SHA-2 build with two separate sv2 builds produced the same digests.

```text
c54470630c6570212addd0df51dcf64d04d4dfa5c17900499c2c7bdb799966b5  linked-code.bin
ba3e162d3bfbae8d70f879803ddb35a60eba7702a3b41636ebd806488303a1b4  linked-comparison.json
```
