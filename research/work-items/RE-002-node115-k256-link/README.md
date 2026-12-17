# RE-002 · RustCrypto k256 linked operations in node #115

All **82,126 bytes in 22 complete k256 FDEs** match the independently linked source bodies. Their earlier unlinked candidates agreed at 80,052 bytes. Three other registered k256 windows already matched at 1,780 bytes. Together those 25 selected windows cover 83,906 exact bytes. This result does not establish the scope of the whole crate. The target is Linux x86-64 node #115 with SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The baseline checkout was `1be086991fa0c2cfed7c72961074473ba3140f56`. The captured ELF never runs.

The [report](linked-comparison.json) records each original inventory ID, symbol, object name, unlinked hash, matching linked hash and byte offset and length within [the concatenated function archive](linked-code.bin). The hex suffix in each ID is the target VA. Every measured function spans a complete FDE. The replay requires the unlinked section SHA-256 to agree with the earlier census and the linked candidate to agree byte for byte with the target, with no masks.

## Sources

The locked [sv1](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock) and [sv2](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock) harnesses supply public [k256 0.13.3 and 0.13.4](K256-LICENSE-MIT) builds. Cargo checks the original crate archive checksums. Relevant support sources include [crypto-bigint](BIGINT-LICENSE-MIT), [subtle](SUBTLE-LICENSE), [once_cell](ONCE-CELL-LICENSE-MIT) and [Rust core](RUST-LICENSE-MIT).

The 0.13.3 release rlib with overflow checks and `CARGO_PROFILE_RELEASE_LTO=false` reproduces 19 measured unlinked bodies. One further 0.13.3 body, `lincomb`, comes from the sv1 ThinLTO build. The sv2 0.13.4 ThinLTO objects supply scalar inversion and affine point encoding. The combination is a set of independently verified candidates. Several versions and configurations compile to identical bodies, so no claim is made about the original release selection or a single historical Cargo graph.

## Placement evidence

The [replay](rebuild.py) associates compiled symbols with prior object section hashes in the vendor, overflow, ThinLTO, zforks and helper censuses. It uses the following independent bindings for the 579 four-byte fields.

* The 178 PLT32 fields resolve to retained helper addresses. Two copies of projective doubling have the same pre-link hash. The calls use the nearest copy, and the two measured implementations use distinct codegen units in source order.
* The 188 GOTPCREL fields use target RELATIVE pointer slots for Rust functions and the named memcpy slot. The [P-256 and Keccak packet](../RE-002-node115-p256-keccak-sha2-link/README.md) supplies verified common bindings. For the additional multiplication and negation overflow helpers, the replay links the original Rust core bodies using their unique message strings and the verified panic_fmt slot at candidate FDEs. Each yields one matching target.
* The 213 PC32 fields include constants, table state and Rust source locations. All 70 consecutive 24-byte k256 location records are referenced. The ELF has 56 records for field_5x52.rs, ten for mul.rs and four for wide64.rs. Compiled file suffixes, source lines and columns select the records. Three repeated groups of twelve field locations map in order to source codegen units 00, 01 and 02. Two repeated wide-scalar locations map to units 03 and 04. The nearby pair of subtle locations belongs to the two selection and encoding paths.
* Two identical 120-byte point constants 240 bytes apart bound the point constant group. The initial choice by caller address failed at 0x2f265e0. Its source actually references the copy defined in unit 02. Selecting by the defining unit reproduces each use. The 31,704-byte static generator table template is placed by the RELATIVE entry targeting the compiled precompute routine and its source initializer field offset. The complete uninitialized template agrees with target data at that placement.

Each generated field uses the destination plus the source addend minus the address of the field. No measured displacement supplies an address. An initial placement that grouped the 0x2f24190 doubling function with the preceding inversion chose the wrong field locations. The emitted object instead shares its location records with the unit 01 square function. Both initial placement failures are consistent with the independent object ownership checks. The alternate-placement control substitutes another candidate where available and otherwise moves the destination eight bytes. Each of the 22 functions fails, with 770 differing bytes in aggregate.

## Offline replay

The tested versions were rustc 1.95.0, Python 3.14.8, pyelftools 0.33, GNU ar and OpenSSL 3.6.5. The first attempt to compile the sv1 harness against system OpenSSL 4.1.1 failed in openssl 0.10.73 with three pointer mutability errors. Using an isolated OpenSSL 3.6.5 prefix resolved the build. Its Arch package SHA-256 was `be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc`. No system package changes were needed.

From the repository root with locked crates cached, point OPENSSL_DIR to a compatible 3.x prefix. The sv2 build can reuse the BN254 build directory.

```sh
packet=research/work-items/RE-002-node115-k256-link
h=research/work-items/RE-002-node115-thinlto-std-vendor-census
triple=x86_64-unknown-linux-gnu
a="$PWD/work/k256-sv1"
b="$PWD/work/ark-bn254-link"
c="$PWD/work/k256-rlib"
OPENSSL_DIR=/path/to/openssl-3-prefix RUSTFLAGS='-C save-temps' cargo +1.95.0 build \
  --release --offline --locked --manifest-path "$h/sv1/Cargo.toml" --target "$triple" --target-dir "$a" -j 4
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --manifest-path "$h/sv2/Cargo.toml" --target "$triple" --target-dir "$b" -j 4
CARGO_PROFILE_RELEASE_LTO=false cargo +1.95.0 build --offline --locked --release --package k256@0.13.3 \
  --manifest-path "$h/sv1/Cargo.toml" --target "$triple" --target-dir "$c" -j 3
python3 -B "$packet/rebuild.py" "$c/$triple/release/deps" "$a/$triple/release/deps" "$b/$triple/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Two replays with the same fresh rlib and independent sv1 and sv2 build directories gave these digests.

```text
0c0a79b04871880ed85b3721cbf93cc62e6f9aba500e6492eca33f9541ccb225  linked-code.bin
23a1a005ad495a729d6d323dbaab451e1b92de4080200a20c0b76857edf246cb  linked-comparison.json
```

Code outside these FDEs, runtime table contents, complete unwind records and whole-node layout remain open.
