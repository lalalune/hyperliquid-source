# RE-002 #11387: exhaustive version, feature, and provenance table for all 131 z_vendor crates of #115

- Component ID: `RE-002` (public dependency lock, issue #11387, delivery area 3 of #3929).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: `Location` positions, binary byte witnesses, archive SHA-256 / VCS revisions, per-release token fits, and `#[cfg(feature = "...")]`-gated module paths are observations. Version sets and Linux x86-64 indistinguishability classifications are bounded inferences from them. The resolved Cargo features are known for the 58 rows whose build a `TypeId` constant fixes (`RE-002-i11387-typeid-version-rows`) and stay `unrecovered` on the other 100.
- Scope included: all 131 `z_vendor/<directory>` names carried by #115's panic `Location` descriptors (2,741 distinct positions, 5,101 descriptors), scored exhaustively against **all 7,269 published crates.io releases** across all 124 unique crates (`published.json` schema v2), plus offline-verified binary code/data witnesses, sparse-index dependency constraints, explicit `z_vendor/hyper` vs `z_forks/hyper-fork` separation, and binary-evidenced Rust features.
- Scope excluded: private forks (`z_forks/*`, tracked under #11388), system shared libraries (tracked separately under RR-03), unrecovered non-Location features, and whole-ELF identity.

## Result

`table.json` is the machine-readable table for all 131 `z_vendor` directories. Every row carries:

- `status` (`exact` / `range` / `unknown`) and `versions` (sorted semver list)
- `version_provenance`: crates.io `.crate` archive SHA-256 and `.cargo_vcs_info.json` git commit SHA-1 for every surviving candidate release
- `evidence`: position count, descriptor count, SHA-256 of the sorted `(file, line, column)` set, lowest descriptor & path VA, and any offline-verified `binary_witness`
- `published`: sparse-index SHA-256, total published crates.io releases scored, and all fitting releases
- `replayed`: in-tree repository vendored source scores (zero contradictions against `published.json`)
- `features`: `{evidenced, witnesses, declared_count, closure, resolved}`; `closure` is `typeid_proven` with the full list in `resolved`, or `unrecovered`
- `typeid_build`: Cargo metadata value and an example `TypeId` constant for rows with a proven build
- `range_resolution`: for every `range` row, either `proven_indistinguishable_on_linux_x86_64` or `open_code_diff` with an explicit audit reason

| Measure | Exhaustive v2 (all 7,269 crates.io releases) | Prior v1 (10 published + local cache) |
| --- | ---: | ---: |
| Total `z_vendor` directories | 131 | 131 |
| Published crates.io releases scored | **7,269** (131/131 dirs) | 696 (10/131 dirs) |
| Exact across all published releases | **111** | 101 (included cache-only false exacts) |
| Range — proven indistinguishable on Linux x86-64 | **20** | — |
| Range — open code diff | **0** | — |
| Unknown | **0** | 0 |
| Directories with binary-evidenced features | **18** | 0 |
| Directories with version and features fixed by a `TypeId` | **58** | 0 |

### Why exhaustive crates.io scoring changed the exact count honestly

Scoring all 7,269 published releases removed local-cache blind spots. Previously-cached "exact" rows such as `tokio` (`1.53.0`/`1.53.1`), `lz4_flex` (`0.11.6`/`0.11.7`), `zmij` (`1.0.22`/`1.0.23`), `parking_lot` (`0.12.2`/`0.12.3`), `keccak-asm` (`0.1.5`..`0.1.8`), `smallvec` (`1.13.1`/`1.13.2`), `secp256k1` (`0.31.0`/`0.31.1`), `serde`/`serde_core` (`1.0.227`..`1.0.229`, closing the lower bound against `1.0.220`..`1.0.226`), and `openssl` (`0.10.70`..`0.10.73`) actually have multiple fitting published releases. Where the diff produces identical Linux x86-64 code/data under #115's features, the row is explicitly classified `proven_indistinguishable_on_linux_x86_64`.

### Binary code/data witnesses re-verified offline by `verify.py`

1. **`hyper` -> exact `0.14.29` (separated from `z_forks/hyper-fork` `0.14.16`).** Across all 255 crates.io releases, only `0.14.29` and `0.14.30` fit the 192 `z_vendor/hyper` Locations. Their sole non-test diff is `src/proto/h1/decode.rs:433` (`ChunkedState::BodyLf` transitions on `b'\n'` to `ChunkedState::Size` = `1` in `0.14.29` vs `ChunkedState::Start` = `0` in `0.14.30`). In #115's `Decoder::decode` (`0x2e2d6a0..0x2e2f89e`, 8,702 B), jump table `0x6162b0[7]` dispatches `BodyLf` to `0x2e2ef8e`, and `0x2e2f00a` executes `41 b4 01 80 fb 0a` (`mov $0x1, %r12b; cmp $0xa, %bl`), proving `0.14.29`. The three 7,945 B `0.14.16`-based fork copies (`0x15c3480`, `0x16c83f0`, `0x2e2b790`) are recorded separately under `private_forks_separation`.
2. **`ark-bn254` & `ark-ec` -> exact `0.5.0`.** `ark-bn254` `0.5.0-alpha.0` and `0.5.0` both fit its 2 Locations; #115's `.rodata` at `0x9426b0` contains the exact 65-byte `0.5.0` `ATE_LOOP_COUNT` array (and omits `0.5.0-alpha.0`'s array). `ark-bn254 0.5.0` requires `ark-ec ^0.5.0`, fixing `ark-ec` to `0.5.0` as well.
3. **`itoa` -> exact `1.0.11`.** Across all releases, `1.0.7..1.0.9`, `1.0.11`, `1.0.14`, and `1.0.17` fit the 2 Locations (`src/lib.rs:215:1` and `224:1`). #115 contains the 200-byte `DEC_DIGITS_LUT` at `0x45b871` (removed in `1.0.17`), and its 32-bit formatters at `0x1704c99` (`I32_MAX_LEN = 11`) and `0x243c021` (`U32_MAX_LEN = 10`) branch to `0x640bf88` / `0x642fb58` (`src/lib.rs:215:1`), which only `1.0.11` places on line 215 (`1.0.7..1.0.9` place `i8..u32` at line 205; `1.0.14`/`1.0.17` have `macro_rules!`/`static` at line 224).
4. **`serde_json` -> `1.0.149` excluded (`1.0.150..1.0.152`).** `MapAccess::next_key_seed` at `0x158f530..0x158f693` directly checks `b'"'` (`0x22` at `0x158f635`) and `b'}'` (`0x7d` at `0x158f64c`) returning `ErrorCode::ExpectedSomeValue` (`0x15`) / `KeyMustBeAString` (`0x11`), introduced in `1.0.150`.
5. **`num_cpus` -> `1.13.0`/`1.13.1` excluded (`1.14.0..1.17.0`, indistinguishable on Linux x86-64).** #115 carries cgroups v2 strings `cpu.max` (`0x93ee1f`) and `cgroup.controllers` (`0x94a00b`), and `1.14.0..1.17.0` reproduce `0x5ba9c20`/`0x5ba9ca0`/`0x5ba9dc0` while `1.13.0`/`1.13.1` miss `0x5ba9c20`/`0x5ba9ca0`. `1.14.0..1.17.0` differ only in `target_os = "aix"`.
6. **`bzip2-sys` -> `0.1.3..0.1.7` excluded (`0.1.8+1.0.8..0.1.12+1.0.8`, indistinguishable on Linux x86-64).** #115's 17,677-byte raw-equal `BZ2_decompress` at `0x6318940..0x631ce4d` (`RE-002-node115-bzip2-block-decoder-link`) is bzip2 1.0.8, excluding `0.1.3..0.1.7` (bzip2 1.0.6). `0.1.8+1.0.8..0.1.12+1.0.8` differ only in `build.rs` and `cfg(not(windows))`.
7. **All 7 `revm-*` crates -> exact `41.0.0`, `alloy-evm` -> `0.37.0`/`0.37.1`, `idna_adapter` -> exact `1.2.0`, `mio` -> `1.2.0..1.2.6`, `socket2` -> `0.6.3..0.6.7`.** Established via fixed-point sparse-index dependency propagation (with `tokio`'s binary-evidenced `net` feature and `revm` transitive constraints).

### Binary-evidenced features (18 crates)

Derived conservatively from `#115` `Location` records inside `#[cfg(feature = "...")]`-gated modules (this list is a lower bound; see `resolved` for the 58 `typeid_proven` rows):

- `tokio`: `fs`, `io-util`, `net`, `process`, `rt`, `rt-multi-thread`, `signal`, `sync`, `time`
- `log4rs`: `ansi_writer`, `compound_policy`, `fixed_window_roller`, `pattern_encoder`, `rolling_file_appender`
- `hyper`: `http2`, `tcp`; `axum`: `json`, `tokio`; `tokio-util`: `codec`; `tower-0.4.13`: `util`
- `lz4_flex`: `safe-decode`; `ruint`: `serde`; `chrono`: `clock`; `k256`: `arithmetic`; `ark-bn254`: `curve`, `scalar_field`; `curve25519-dalek-ng`: `u64_backend`; `sec1`: `point`; `serde_json`: `std`; `bitvec`: `alloc`; `crossbeam-deque`: `std`; `crossbeam-epoch`: `alloc`, `std`; `futures-channel`: `alloc`, `std`; `futures-util`: `alloc`

### Top 10 largest missing crates (by matched bytes in `audit.json`)

All 10 are now exhaustively verified across every published crates.io release:
`h2` (**exact `0.3.26`**), `hyper` (**exact `0.14.29`**), `ark-ff-0.5.0` (**exact `0.5.0`**), `clap` (**exact `2.34.0`**), `http-0.2.12` (**exact `0.2.12`**), `blst` (**exact `0.3.17`**), `k256` (**`0.13.3`/`0.13.4`**, proven indistinguishable without `schnorr`), `blake3` (**exact `1.7.0`**), `sysinfo` (**exact `0.29.11`**), `log4rs` (**exact `1.3.0`**).


### Additional refinements (v2.1)

- **`sec1` pinned to exact `0.7.3`**: `k256` (`0.13.3`/`0.13.4`) unconditionally requires `elliptic-curve ^0.13.8`, whose sole `>=0.13.8` release (`0.13.8`) requires `sec1 ^0.7.1`, excluding `0.3.0-pre.4` and `0.3.0`.
- **`primitive-types` narrowed to `0.12.1` / `0.12.2`**: `ethabi 18.0.0` (exact) requires `ethereum-types ^0.14.0` (`0.14.0`/`0.14.1` both require `primitive-types ^0.12`), and `primitive-types 0.7.3` only accepts `impl-serde ^0.3.1` (contradicting exact `impl-serde 0.4.0`).
- **Binary witness #8 — `want` narrowed to `0.3.1` / `0.3.2` (`proven_indistinguishable_on_linux_x86_64`)**: `#115` `0x5d0df80..0x5d0e092` (274 B `want::Giver::poll_want`, raw-equal to `RE-002-node115-utf8-want-link/linked-code.bin[304:578]`) and absence of `want 0.3.0` `log::trace!` literals exclude `0.3.0`; `0.3.1` vs `0.3.2` differ only by adding `#[inline] pub fn unwant(&mut self)`, uncalled by `hyper 0.14.29`.
- **Binary witness #9 — `k256` feature `precomputed-tables`**: `.data` `0x64f3cd8` (31,704 B `GEN_LOOKUP_TABLE`) with `R_X86_64_RELATIVE` at `0x64fb8a8 -> 0x2f265e0` (`precompute_gen_lookup_table`).

### Additional refinements (v2.2)

- **Binary witness #10 — `icu_normalizer` pinned to exact `1.5.0` and `icu_collections` pinned to exact `1.5.0`**: `#115` `.rodata` contains both verbatim `icu_normalizer_data 1.5.0` `normalizer_uts46d_v1` tables (`6,224 B` at `0x62b2ac`, SHA-256 `cfdd4cc7…88cbb3`; `35,024 B` at `0x62cafc`, SHA-256 `8a97cfde…c2faa99`), whereas `icu_normalizer_data 1.4.0`'s tables (`2,524 B`, `25,452 B`) have 0/2 matches. Because `icu_normalizer 1.4.3` requires `icu_normalizer_data ~1.4.0`, only `1.5.0` (`~1.5.0`) fits, which in turn requires `icu_collections ~1.5.0` (`1.5.0`).
- **Binary witness #11 — `alloy-consensus` pinned to exact `2.3.0` and `alloy-eips` narrowed to `2.3.0..2.4.2`**: In `#115` `EthereumTxEnvelope::decode_2718` `fallback_decode` (`0x22df05d..0x22df470`), after `Legacy` fails, each typed variant (`0x2987a00` EIP-7702, `0x2987130` EIP-1559, `0x29875e0` EIP-4844, `0x2986c90` EIP-2930) decodes, unconditionally drops the decoded transaction (`0x22fb3f0`/`0x22fb2f0`/`0x230fe00`/`0x230fec0`), and returns `Err(Eip2718Error::UnexpectedType(0))` at `0x22df45e`. That `decoded.ty() != 0` guard in `Signed::fallback_decode` (`src/signed.rs:549`) was added in `2.3.0` (absent in `2.2.0`). `alloy-consensus 2.3.0` requires `alloy-eips ^2.3.0`, excluding `alloy-eips 2.2.0`.
- **Binary witness #12 — `smallvec` (`1.13.1`/`1.13.2`) -> `proven_indistinguishable_on_linux_x86_64`**: The sole non-test diff between `1.13.1` and `1.13.2` is reordering `panic!("index exceeds length")` inside `SmallVec::insert`; that panic string is absent from `#115` `.rodata`, proving `SmallVec::insert` is uninstantiated.
- **`iana-time-zone` (`0.1.57..0.1.65`) -> `proven_indistinguishable_on_linux_x86_64`**: The sole Linux x86-64 source diff (`src/tz_linux.rs:92` `ok_or_else` -> `ok_or` in `0.1.62`) compiles to byte-identical `12,616 B` `.text` under `rustc 1.95.0 -C opt-level=3` (SHA-256 `0a2b4f67…c6f8f3`).

### Additional refinements (v2.3)

- **Binary witness #13 — `alloy-sol-types` pinned to exact `1.6.1` and `alloy-primitives` narrowed to `1.6.1..1.8.1`**: In `#115`, both the 3-topic `Transfer(address,address,uint256)` decoder (`0x3897340`) and the 2-topic decoder (`0x38bf120`) enforce exact topic count (`0x389734e` `cmp $3, %rdx; jb; jne`; `0x38bf17e` `cmp $2, %r10; jb; jne`, added in `1.6.1`'s `TopicList::detokenize`), store tag `0xb` for `Error::Other("topic list length mismatch")` (`0x38973f8`, shifted from `0xa` in `1.6.0`), and store tag `0x7` for `Error::InvalidEventSignatureHash` (`0x389753d`, added in `1.6.1`). `alloy-sol-types 1.6.1` requires `alloy-primitives ^1.6.1`, excluding `alloy-primitives 1.6.0`.
- **Binary witness #14 — `futures-core` pinned to exact `0.3.31`**: `#115` emits `lock andq $-3` (`self.state.fetch_and(!WAKING, Release)`) at 3 inlined `AtomicWaker::wake` sites (`0x14fbd14`, `0x2e717a4`, `0x2e72f34`). `0.3.32..0.3.34` replaced it with `swap(WAITING, Release)` (`xor; xchg`), excluding `0.3.32..0.3.34`.
- **Binary witness #15 — `serde_path_to_error` narrowed to `0.1.16..0.1.19` (`proven_indistinguishable_on_linux_x86_64`)**: `#115` `Path::fmt` (`0x5c5f3e0`) calls standalone `Segment::fmt` (`0x5c5f130`, 168 B, SHA-256 `b731b036…0990ea`) and writes separator `"."` / `"?"` (`0x946f3c`). That refactor was added in `0.1.16` (excluding `0.1.12..0.1.15`), and `0.1.16..0.1.19` differ only in `#![doc(html_root_url)]` and `#![allow(clippy::...)]`.
- **Binary witnesses #16–#20 & `crossbeam-epoch` -> `proven_indistinguishable_on_linux_x86_64`**:
  - `secp256k1` (`0.31.0`/`0.31.1`): all 4 diffed `cfg(feature = "serde")` visitor strings absent from `#115`; remaining diffs are `#[deprecated]` notes and tests.
  - `openssl` (`0.10.70..0.10.73`): all 7 diffed OpenSSL C symbols (`EVP_rc2_cbc`, `EVP_rc2_40_cbc`, `PKCS12_create`, `EVP_MD_fetch`, `EVP_CIPHER_fetch`, `EVP_PKEY_get_base_id`/`EVP_PKEY_base_id`) and all 9 `pkey::Id::Debug` strings absent from `#115`; remaining diffs are `cfg(awslc)`/`cfg(boringssl)`/docs/tests.
  - `httpdate` (`1.0.2..1.0.4`): all 7 RFC 850 weekday prefixes `"Monday, "`..`"Sunday, "` absent from `#115` (only `HttpDate::fmt` buffer at `0x61a79d` is linked), proving `parse_rfc850_date` (`1.0.3->1.0.4`) is unlinked; `1.0.2->1.0.3` only removes redundant `as u8` casts.
  - `memchr` (`2.7.3..2.8.2`): `memmem`/`packedpair` absent from `#115`, `arch::all::memchr` is `cfg(not(target_feature = "sse2"))` on `x86_64`, `vector.rs` diff is big-endian NEON only; all 7 reproduce the same 6 `#115` FDEs.
  - `primitive-types` (`0.12.1`/`0.12.2`): `0xPrefixedHexString` (`json-schema`) absent from `#115`, `2^128` f64 (`0x47f0000000000000`) absent from `.rodata`, and `1277 - leading_zeroes` absent from `.text`, proving `U256::to_f64_lossy` is unlinked.
  - `crossbeam-epoch` (`0.9.19`/`0.9.20`): sole diff (`fmt::Pointer` for `Owned`/`Shared`) compiles byte-identically under `rustc 1.95.0 -C opt-level=3` for all `Sized` `T` (`#115` links only `crossbeam-deque 0.8.5`, zero DST `Pointable` impls).

### Additional refinements (v2.4)

- **Binary witness #21 — `httparse` pinned to exact `1.9.4`**: `#115` `avx2::match_uri_vectored` (`0x2e571e0..0x2e57273`) mutates `Bytes.cursor` in-place (`0x2e5724d`, excluding `1.9.0..1.9.2`) and both `avx2` functions tail-call `sse42` for `<32 B` (`0x2e5725e -> 0x2e57320`, `0x2e57302 -> 0x2e574c0`, excluding `1.9.5` which switched to `swar`).
- **Binary witness #22 — `mio` narrowed to `1.2.1..1.2.6` (`proven_indistinguishable_on_linux_x86_64`)**: `#115` `0x5ceedd0..0x5ceedeb` clamps the `epoll_wait` timeout to `0x7fffffff` (`i32::MAX`) immediately before `call *epoll_wait@GOTPCREL` (`0x5ceedfc`, GOT `0x64eb060`), added in `1.2.1` (excluding `1.2.0`). `1.2.1..1.2.6` differ on Linux x86-64 only in docs, foreign-OS cfgs, and UDS (`mio`/`tokio` UDS paths and `UnixListener`/`UnixDatagram` are absent from `#115`).
- **Binary witness #23 — `parking_lot_core` (`0.9.4..0.9.12`) -> `proven_indistinguishable_on_linux_x86_64`**: `DeadlockedThread` and `parking_lot_core::parking_lot::deadlock` are absent from `#115` (`deadlock_detection` OFF, neutralizing `0.9.11->0.9.12`); `0.9.4->0.9.5` `timespec` literal vs `mem::zeroed()` compiles byte-identically under `rustc 1.95.0 -O`; all other diffs are non-Linux (`unix.rs`/Windows/SGX/Wasm), tests, docs, or unused re-export.
- **Binary witness #24 — `sha2` (`0.10.0..0.10.9`) -> `proven_indistinguishable_on_linux_x86_64`**: The sole `K64X2` SHA-512 table (`0x4575e0`) in `#115` `.rodata` is referenced only by `sha2-0.9.9` (`0x5c637b5`, `0x5c63250`/`0x5c63eb0`), while `z_vendor/sha2/src/sha512`, `soft_compact`, and SHA-256/SHA-512 OID DER bytes are absent from `#115`, leaving zero x86-64 SHA-256 code diff across `0.10.0..0.10.9`.

### Additional refinements (v2.5)

- **Binary witness #25 — `alloy-trie` narrowed to `0.9.5..0.9.8` (`proven_indistinguishable_on_linux_x86_64`)**: `#115` `HashBuilder::update` grows `Vec<RlpNode>` with `align=1, size=0x22` (34 B) at `0x142489a` and initializes `RlpNode::default()` via 1-byte `movb $0` at stride `0x22` (`0x14239f0`, `0x1423a30`), matching `0.9.5+` `RlpNode { len: u8, buf: [MaybeUninit<u8>; 33] }` and excluding `0.9.3`/`0.9.4` (`ArrayVec<u8, 33>`, 36 B align 4). Across `0.9.5..0.9.8`, `alloy-trie/src/account.rs`, `account_extension`, `alloy-trie/src/proof/verify.rs`, `ProofVerificationError`, and `ValueMismatch` are all absent from `#115`.
- **Binary witness #26 — `lru` narrowed to `0.16.2..0.16.4` (`proven_indistinguishable_on_linux_x86_64`)**: `#115` `lru::LruCache::put` (`0x24a6165 -> 0x6431418` `lru/src/lib.rs:404:54`) calls `0x2502130` at `0x24a614e`, whose overflow panic at `0x250225b` references `0x6431990` (`z_vendor/hashbrown-0.16.1/src/raw/mod.rs:91:9`), excluding `0.16.1` (`hashbrown ^0.15.2`) and `0.17.0..0.18.2` (`hashbrown ^0.17.0`). `0.16.2->0.16.3` is a Miri Stacked Borrows cast provenance fix with identical x86-64 codegen, and `0.16.3->0.16.4` adds `*_with_key` wrappers whose delegation inlines identically.
- **Binary witnesses #27–#30 -> `proven_indistinguishable_on_linux_x86_64`**:
  - `arc-swap` (`1.7.0..1.9.4`): `Pointer not aligned enough for RefCnt::TAG`, `arc-swap/src/weak.rs`, and `arc-swap/src/strategy/rw_lock.rs` are absent from `#115`; for `TAG=0` (`Arc`/`Option<Arc>`), `Debt::encode`/`check_tag` fold away and `Relaxed`/`Acquire`/`Release -> SeqCst` loads/CAS emit identical x86-64 `mov`/`lock cmpxchg`.
  - `socket2` (`0.6.3..0.6.7`): `socket2/src/sys/unix.rs` and `socket2/src/sockaddr.rs` (`AF_UNIX` pathname helpers) are absent from `#115`; remaining Linux x86-64 diffs are purely additive (`AF_IUCV`, `min_ttl_v4`, `min_hopcount_v6`, `as_mut_ptr`, `Send` for `MsgHdr`/`MsgHdrMut`), codegen-identical (`MsgHdr::with_addr`), or non-Linux `cfg`s.
  - `alloy-eips` (`2.3.0..2.4.2`): `eip2718`/`eip7685` diffs are doc-only, `kzg` (`c_kzg`) is absent, and `eip7594`/`sidecar.rs`/`eip7910`/`eip8282` (`BEACON_ROOTS`, `BUILDER_DEPOSIT_CONTRACT`, and both 20-byte EIP-8282 contract addresses) are all absent from `#115`.
  - `const-oid` (`0.9.0..0.9.6`): all 4 descriptors (`0x6407680..0x64076c8`) live solely in the 2 functions at `0x167b8a0..0x167bb80` (715 B, byte-identical across all 7 releases under `rustc 1.95.0 -O`), while `const-oid/src/{db,encoder,parser,error}.rs` and `"malformed OID"`/`"arc too big"`/`"trailing base128"` are absent from `#115`.

### Additional refinements (v2.6)

- **Binary witness #31 — `jsonrpsee-core` narrowed to `0.25.0..0.26.1` (`proven_indistinguishable_on_linux_x86_64`)**: `#115` `prepare_error` (`0x2e38869..0x2e38a65`) calls `serde_json::from_slice::<InvalidRequest>` (`0x1d782c0 -> 0x1f91a70`, checking `'['`/`'{'` at `0x1f91aef`) directly, returning `"Invalid request"` (`0x616792`) on `Ok` and `"Parse error"` (`0x616787`) on `Err` with no `&RawValue` / `starts_with('{')` pre-check — excluding `0.26.2` (and coupled `jsonrpsee-types 0.26.2`). Across `0.25.0..0.26.1`, `jsonrpsee-core/src/server/subscription.rs` (`SubscriptionId`/`SubscriptionPermit`/`unsubscribe`) and `src/middleware/` (`RpcLogger`) are absent from `#115`.
- **Binary witness #32 — `alloy-evm` (`0.37.0`/`0.37.1`) -> `proven_indistinguishable_on_linux_x86_64`**: The sole `#115` file `alloy-evm/src/eth/env.rs` is byte-identical across `0.37.0`/`0.37.1` and does not reference `EvmInternals` or `BlockEnvironment`; all 5 changed files (`src/{env,evm,precompiles,traits}.rs`, `src/eth/block.rs`) and `EvmInternals`/`BlockEnvironment`/`PrecompilesMap`/`EthBlockExecutor`/`DynPrecompile` are absent from `#115`.
- **Binary witness #33 — `arrayvec` (`0.7.4`, `0.7.6..0.7.9`) -> `proven_indistinguishable_on_linux_x86_64`**: `arrayvec/src/arrayvec.rs`, `ArrayVec: largest supported capacity`, and `cfg(feature = "borsh")` (`"Expected a string no more than"`) are absent from `#115`; in `src/array_string.rs`, `#[repr(C)] { len: u32, xs: [u8; CAP] }` matches x86-64 `#[repr(Rust)]` alignment-sorted layout, `pop()` `chars().rev().next() == chars().next_back()`, and `as_ptr`/`AsRef<Path>` are purely additive.

### Additional refinements (v2.7)

- **Binary witness #34 — `ethers-core` pinned to exact `2.0.14`**: `#115` `0x16a2462..0x16a2484` executes `assert_eq!(pubkey.len(), 64, "raw public key must be 64 bytes")` (`0x459bd0` = `64usize`, `0x47be09` message) with Location `0x6408f68` (`src/utils/mod.rs:406:5`). Across all 11 candidate releases (`2.0.1-alpha.1..2.0.14`), **only `2.0.14`** places that `assert_eq!` at line 406 (`2.0.1-alpha.1..2.0.10` place `to_checksum` or doc comments at line 406).
- **Binary witness #35 — `anyhow` narrowed to `1.0.80..1.0.86` (`proven_indistinguishable_on_linux_x86_64`)**: `#115` `0x1456897` executes `call *0x28(%rax)` (`ErrorVTable.object_backtrace` at `+0x28`, 5 slots before `object_backtrace`) and `0x1456a3e` calls `.expect("backtrace capture failed")` (`0x45b6b2`) at Location `0x63f7258` (`src/error.rs:939:14`), excluding `1.0.101` (which added `object_reallocate_boxed`, shifting `object_backtrace` to `+0x30` and moving line 939 into `struct ErrorImpl`). Across `1.0.80..1.0.86`, all diffs are docs, macro metavariable renames in `ensure.rs`, and an unused import under `cfg(feature = "backtrace")` (zero runtime code diff).
- **Binary witness #36 — `alloy-rpc-types-eth` (`2.0.0..2.3.0`) -> `proven_indistinguishable_on_linux_x86_64`**: `"Transaction is not buildable"` (`request.rs::build_typed_simulate_transaction`) is absent from `#115`; all remaining diffs across `2.0.0..2.3.0` are docs, unit tests, identical MIR (`match -> ?` in `filter.rs`), or default type parameter `L = RpcLog` on `FilterChanges`.
- **Binary witness #37 — `axum-extra` (`0.4.0-rc.1..0.8.0`) -> `proven_indistinguishable_on_linux_x86_64`**: The sole `#115` file `src/extract/with_rejection.rs` has `0` diff lines across all 16 releases `0.4.0-rc.1..0.8.0`, and all 13 other `axum-extra` module/rejection strings are absent from `#115`.

### Additional refinements (v2.8)

- **Binary witness #4 (extended) — `serde_json` (`1.0.150..1.0.152`) -> `proven_indistinguishable_on_linux_x86_64`**: `$serde_json::private::Number` is absent from `#115` `.rodata` (`cfg(feature = "arbitrary_precision")` OFF, neutralizing `src/de.rs:948` `buf != "-0"`), and **0 `cvtsd2ss` (`f2 [40-4f]? 0f 5a`) instructions exist across all 83,719,936 bytes of `#115` `.text`** (proving `Number::as_f32` `N::Float(n) => Some(n as f32)` is uninstantiated); all remaining `1.0.150..1.0.152` diffs are doc URL, unused `RawValue::from_string_unchecked` (`debug_assert!` only), and identical-codegen `usize::max_value -> usize::MAX`.
- **Binary witness #38 — `alloy-primitives` narrowed to `1.6.1..1.7.3` (excluding `1.8.0` and `1.8.1`)**: `#115` `BytesVisitor::visit_seq` on `serde::__private::de::Content::Seq` at `0x3efa2de..0x3efa307` (called at `0x3b54ba0` inside the `ContentDeserializer` referencing `BytesVisitor`'s `Expected` vtable `0x647af20 -> 0x3f14790 -> 0x45a698` `"a variable number of bytes represented as a hex string, an array of u8, or raw bytes"`) computes `r15 = (end - ptr) >> 5` and passes `%r15` directly into `__rust_alloc` (`0x64df480`) with zero `MAX_PREALLOC = 1024 * 1024` clamp, excluding `1.8.0` and `1.8.1`.

### Additional refinements (v2.9)

- **`TypeId` builds**: `verify.py` recomputes 29 `TypeId` constants of `#115` through `RE-002-i11387-typeid-version-rows`. Each fixes a crate's version and resolved features. 31 rows are covered, with no contradiction to the other evidence.
- 14 range rows become exact: `anyhow 1.0.86`, `form_urlencoded 1.2.1`, `iana-time-zone 0.1.60`, `lz4_flex 0.11.6`, `mio 1.2.2`, `openssl 0.10.72`, `openssl-sys 0.9.107`, `parking_lot 0.12.3`, `parking_lot_core 0.9.12`, `serde 1.0.229`, `serde_core 1.0.229`, `smallvec 1.13.2`, `socket2 0.6.4`, `tokio 1.53.1`. Earlier sections describe these rows before this step.
- **Correction, two feature witnesses withdrawn**: a gated module only proves its feature when the crate does not also declare the module without it. `h2` declares `mod frame` under `not(feature = "unstable")` and under `feature = "unstable"` (`src/lib.rs` 120-125), so its Locations at `src/frame/data.rs` 29 and 153, which are ungated `assert!`s, say nothing about `unstable`. `serde_json` declares `mod ser` twice in the same way, so `src/ser.rs` does not prove `std` (`axum 0.6.20` still requires it through the default features). `verify.py` drops both (`WITHDRAWN_WITNESSES`); `published.json` keeps the original record. The gates of the other rows were checked again in the sources: the only other double declarations are in `tokio`, whose features a `TypeId` proves. Lane #11391 reported the h2 error and finds `h2` built without `unstable`.

### Additional refinements (v2.10)

- **Binary witness #39 — `alloy-primitives` pinned to exact `1.6.1` (excluding `1.7.0..1.7.3`)**: `alloy-primitives 1.7.0` replaced `#[derive(Ord)]` on `FixedBytes<N>` (which lowers to `memcmp`) with `cmp_bytes_unrolled` (`bswap` big-endian `u64` chunks, zero `memcmp` calls for `N <= 32`, including `B256 = FixedBytes<32>`). In `#115`, `alloy_trie::root::storage_root_unhashed` (`0x144b500..0x144bc38`, 1,848 B, SHA-256 `a4117a0c…48bf1099`, sorting `Vec<(B256, U256)>` by key) calls `ipnsort` (`0x144c230..0x144c3b8`, 392 B, SHA-256 `9dea49ca…eae0f44c7`) via GOT slot `0x64dfb68` at `0x144bba7`; both `ipnsort` (`0x144c253`) and `quicksort` (`0x144c50a` inside `0x144c3c0..0x144ca99`, 1,753 B, SHA-256 `56bc25df…ff90aa3`) invoke `memcmp@GOT` (`0x64dfb50`) with `edx = 0x20` (`32` bytes), proving `alloy-primitives 1.6.1` exact (matching `alloy-sol-types 1.6.1`).

### Additional refinements (v2.11)

- **More `TypeId` builds**: 41 constants now fix 58 rows. The new ones come from `RE-002-i11389-typeid-http-stack` (#11389) and from the second step of `RE-002-i11387-typeid-version-rows`. No build contradicts another rule of this table.
- 10 range rows become exact: `crossbeam-epoch 0.9.20`, `futures-util 0.3.31`, `httpdate 1.0.3`, `jsonrpsee-types 0.26.0`, `memchr 2.7.4`, `serde_json 1.0.151`, `serde_path_to_error 0.1.16`, `want 0.3.1`, `zmij 1.0.23`, and `jsonrpsee-core 0.26.0`, whose other releases need another `jsonrpsee-types`.
- For `memchr` and `serde_json` this corrects the working assumption 2.8.2 and 1.0.152 of earlier packets. Their machine code in #115 is the same in these releases, as v2.5 and v2.8 say, so matched windows are not affected; `-C metadata` and `TypeId` values are.

## Reproduce

From the repository root, offline (Python 3.12, stdlib only plus `RE-002-node115-data-objects` readers):

```sh
p=research/work-items/RE-002-i11387-crate-version-table
python3 -B "$p/verify.py"
python3 -B "$p/check_lock.py" src/hl-node/Cargo.lock
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_i11387_crate_version_table
```

`verify.py` re-decodes all 5,101 `Location` descriptors from `#115`, replays every in-tree vendored crate, re-verifies all 39 binary witnesses directly on `#115`, runs 56 fail-closed corruption controls (including 18 in-memory binary byte flips), and requires `table.json` byte-identical. Raw output: `offline.log`.

## Limitations and next step

- No range row has an open code difference any more: `111` rows are exact and `20` are proven indistinguishable on Linux x86-64, which is a stated reason for each.
- `check_lock.py src/hl-node/Cargo.lock` reports 43 match, 15 conflict and 73 missing (`lock-check-hl-node.log`), after aligning 21 `#115` packages in `src/hl-node/Cargo.lock` (`openssl 0.10.72`, `openssl-sys 0.9.107`, `bitflags 2.13.1`, `futures-task 0.3.31`, `getrandom 0.2.15`, `libc 0.2.186`, `log 0.4.22`, `memchr 2.7.4`, `mio 1.2.2`, `pin-project-lite 0.2.14`, `pin-utils 0.1.0`, `socket2 0.6.4`, `alloy-eip2930 0.2.3`, `alloy-eip7702 0.6.3`, `alloy-rlp 0.3.16`, `alloy-trie 0.9.8`, `either 1.17.0`, `nybbles 0.4.8`, `ruint 1.20.0`, `thiserror 2.0.9`, `thiserror-impl 2.0.9`; see `RE-002-i11387-lock-feature-join`).
