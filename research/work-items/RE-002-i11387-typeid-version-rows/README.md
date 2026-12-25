# RE-002 #11387: crate versions and features fixed by TypeId constants of node #115

- Component ID: `RE-002` (public dependency lock, issue #11387).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: the constants in the binary are observations. A crate build (version, features, dependency
  builds) is an inference from an equal 128-bit hash. What no constant covers stays unresolved.
- Scope included: the builds behind 18 more `TypeId` constants, and those of `RE-002-i11389-typeid-http-stack`, joined to the 131-row version table.
- Scope excluded: package source text and checksums, private forks, system libraries, a node build.

## Why a TypeId fixes a build

Cargo hashes a crate's name, version, features, profile and the hashes of all its dependency builds into
`-C metadata`. rustc hashes that value into the `StableCrateId`, and the `StableCrateId` into every `TypeId` of
the crate. Node #115 returns 100 different `TypeId` constants from `type_id` functions
(`RE-002-node115-cargo-metadata-oracle/target-ids.txt`). A recomputed `TypeId` that equals one of them therefore
fixes the version **and the resolved features** of the crate and of everything it was compiled against, including
build scripts and proc macros.

The two earlier packets, `RE-002-node115-cargo-metadata-oracle` and `RE-002-i11389-typeid-lockfile-graph`, proved
the method and the first units. This packet adds 66 units and types with arguments (`anyhow::ErrorImpl<E>`), and
in a second step (`units-w2.tsv`, `types-w2.json`) 11 units that build on the units of `RE-002-i11389-typeid-http-stack`.

## Result

| Crate build | Features | Metadata | Constant(s) in #115 |
| --- | --- | --- | --- |
| anyhow 1.0.86 | default, std | `4476ca55770fb53a` | `ErrorImpl<E>` for six types `E` |
| openssl 0.10.72, openssl-sys 0.9.107 | default; none | `b1e8e88583ccfadc` | `ErrorStack`, `ssl::Error` |
| url 2.5.4 (idna 1.0.3, ICU 1.5) | default, std | `3fc69fdffcc0e8d2` | `ParseError` |
| secp256k1 0.29.0, secp256k1-sys 0.10.0 | alloc, default, recovery, std | `5074505d4d77ad6d` | `Error`, `InvalidParityValue` |
| chrono 0.4.38 (iana-time-zone 0.1.60) | `units.tsv` | `8272f26f9c46ee74` | `ParseError` |
| lz4_flex 0.11.6 (twox-hash 2.1.3) | `units.tsv` | `b8becfde7a92c9d6` | `DecompressError` |
| hex 0.4.3 | alloc, default, serde, std | `a7324ceb200ad7f2` | `FromHexError` |
| http-body 0.4.6 | none | `ed300ff663ba9d20` | `LengthLimitError` |

Second step:

| Crate build | Metadata | Constant in #115 |
| --- | --- | --- |
| jsonrpsee-types 0.26.0, on http 1.1.0 and thiserror 2.0.9 (both `default,std`) | `820af0f99e5da5b0` | `ErrorObject` |
| serde_path_to_error 0.1.16 | `be6905caaf159db6` | `Error<serde_json::Error>` |
| `z_forks/hyper-tls-fork`: package `hyper-tls` 0.5.0 without features, on tokio-native-tls 0.3.1 and `z_forks/hyper-fork` | `eab94c3e9b36de6b` | `ForceHttpsButUriNotHttps` |

- The forks are path dependencies. cargo hashes the path below the workspace root for them, so the constant also fixes the
  directory. The build of `hyper-fork` (0.14.16, metadata `599b44bcd6482ea8`, socket2 0.4.10) was found by lane #11389
  (`RE-002-i11389-typeid-rebuilt-rows`, PR #20784). The constant of hyper-tls-fork confirms it independently. With the public
  hyper 0.14.29 in its place, no build matches.
- A lifetime argument (`ErrorObject<'_>`) is hashed as an erased region. Two types printed by rustc 1.95.0 checked this.
- All packets together: 41 constants, 181 compilation units, 133 crate versions.
- 58 of the 131 `z_vendor` directories now have a proven version and a proven feature list
  (`proven-rows.json`). None contradicts the version table.
- Rows of the table that become exact in the second step: crossbeam-epoch 0.9.20, futures-util 0.3.31, httpdate 1.0.3,
  jsonrpsee-types 0.26.0, memchr 2.7.4, serde_json 1.0.151, serde_path_to_error 0.1.16, want 0.3.1 and zmij 1.0.23.
- 14 rows became exact in the first step: anyhow, form_urlencoded, iana-time-zone, lz4_flex, mio, openssl,
  openssl-sys, parking_lot, parking_lot_core, serde, serde_core, smallvec, socket2, tokio.
- `e6955ca6...` is `hex::FromHexError`. The matching type of `const-hex` is a different crate, so this constant
  says nothing about the `const-hex` row.
- Repository replays that used openssl 0.10.73 and openssl-sys 0.9.109 used the wrong release.

### Comparison with `src/hl-node/Cargo.lock`

`check_lock.py`: of 133 proven crate versions the lock has 33, has another version for 26, and lacks 74
(`lock-check.log`). The lock cannot reproduce the node's `TypeId` values until these agree.

## Files

- `units.tsv`: compilation units, same ten columns as the earlier packets (id, crate, version, features, profile,
  mode, codegen, target kind, target name, dependencies).
- `units-w2.tsv`, `types-w2.json`: the second step. A version `0.5.0@z_forks/hyper-tls-fork` is a path dependency.
- `types.json`: type definitions and the constants they give. `wraps` names a type argument.
- `generic.py`: the `TypeId` hash with type arguments and `repr`. `calibration.json` holds four values printed by
  rustc 1.95.0 from `search/calibration.rs`; `verify.py` reproduces them.
- `search/graph_search.rs`: the search over alternative versions and features. `url.tsv` and `url.vars` are the
  input that found the url build.
- `search/w2_search.py`: the search of the second step (40,395 builds, three found).

## Reproduce

From the repository root, offline, Python 3.12 standard library:

```sh
p=research/work-items/RE-002-i11387-typeid-version-rows
python3 -B "$p/verify.py"                             # offline.log
python3 -B "$p/check_lock.py" src/hl-node/Cargo.lock  # lock-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_i11387_typeid_version_rows
```

The node is only read, never run. `verify.py` recomputes every constant, finds it in a `type_id` function of #115,
and then changes the version and the feature list of each of the 181 units, one at a time. Exactly the constants
that depend on the changed unit must change.

The search needs rustc 1.95.0:

```sh
cd research/work-items/RE-002-i11387-typeid-version-rows/search
rustc +1.95.0 --edition 2021 -C opt-level=3 -o /tmp/graph_search graph_search.rs
/tmp/graph_search url.tsv url.vars 4 ../../RE-002-node115-cargo-metadata-oracle/target-ids.txt
```

It tests 5,971,968 url builds and reports one.

## Limitations

- The hash covers versions, features and the graph. It does not cover package source text, so a patched vendored
  copy under the same version would give the same value.
- `cc`, `autocfg` and the other host units are proven only as inputs of the builds listed here.
- The largest search tested about 10^9 builds. An accidental match on the 64-bit metadata value against 100
  constants has a chance of about 10^-8 there.

Searches without a match, all limited to the versions and features tried:

| Type | Builds tested | Varied |
| --- | ---: | --- |
| `serde_json::Error` | 64,512 and 114,960,384 | 1.0.150 to 1.0.152, without and with `preserve_order` (indexmap 2.10.0, hashbrown 0.15.2) |
| `serde_json::Error` | 41,803,776 | the same with `preserve_order` and `raw_value`, and every release of equivalent 1.0, foldhash 0.1 and allocator-api2 0.2.9 to 0.2.22 |
| `serde_json::Error` | 522,547,200 | the same with the `rayon` feature of indexmap and hashbrown (rayon 1.10.0, either 1.15.0 to 1.19.0, crossbeam-utils 0.8.18 to 0.8.23) |
| `axum_core::Error` | 98,058,240 | futures-util 0.3.31, async-trait, tower, rustversion |
| tokio-util `LengthDelimitedCodecError` | 47,677,440 | tokio-util 0.7.11, tracing 0.1.41, futures-util 0.3.31 |
| `native_tls::Error` | 1,409,400 | native-tls 0.2.12, log 0.4.8 to 0.4.36 |
| `rocksdb::Error` | 5,543,424 | rocksdb 0.21.0, librocksdb-sys 0.11.0+8.1.1, bzip2-sys 0.1.11 and 0.1.12, libz-sys 1.1.16 to 1.1.22, lz4-sys 1.9.4 to 1.11.1, zstd-sys 2.0.10 to 2.0.13, and for bindgen 0.65.1: regex 1.10.4 to 1.11.1, clang-sys 1.7.0 to 1.8.1, libloading 0.8.3 to 0.8.9, prettyplease 0.2.15 to 0.2.37, glob 0.3.1 and 0.3.2, lazy_static 1.4.0 and 1.5.0 |

`RE-002-i11389-typeid-http-stack` has since found the builds of the first five rows; these searches had assumed memchr 2.8.2 or
log without its level features. In the rocksdb search not every pair of versions was tried.

Constants that are still without a build and would settle further rows (types named after their `Debug` and `Display` strings): `alloy_consensus::crypto::InvalidSignatureS`
(`8b66ac0f...`, `0x14367c0`), `rocksdb::Error` (`80daf412...`, `0x1695db0`), the `Eip712Error` of ethers-core (`1fd88e9a...`,
`0x4234640`) and the types of axum 0.6.20 (#11389).

Next question: which of the bindgen inputs of librocksdb-sys can be read from #115 or from other proven builds, so that the
rocksdb search becomes small?
