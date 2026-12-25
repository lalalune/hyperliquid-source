# RE-002: exact http, tokio and tracing-core builds in node #115, read from their TypeIds

- Component ID: vendored-crates (issue #11389).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the 11 constant matches and for the addresses in `partial-row-typeids.json`;
  inference for the type names given to the partial rows.
- Scope: which crate versions, features and dependency versions produced three crates of the node. No window is
  registered, no bytes are claimed and no gate changes. The node is only read as data.

## Result

`RE-002-node115-cargo-metadata-oracle` proved five crate builds and asked which versions and features http, openssl,
serde_json, h2 and hyper need. This packet answers it for http and adds tokio and tracing-core:

| Build | `-C metadata` | Constants of #115 it reproduces |
| --- | --- | --- |
| http 0.2.12 (no features) | `635df6f9d13670e4` | 8: `Error`, `InvalidMethod`, `InvalidStatusCode`, `InvalidHeaderName`, `InvalidHeaderValue`, `MaxSizeReached`, `InvalidUri`, `InvalidUriParts` |
| tokio 1.53.1 (`full`, no `test-util`) | `5ee94ad16a6ba172` | 2: `JoinError`, `Elapsed` |
| tracing-core 0.1.34 (`once_cell,std`) | `af32733853156f17` | 1: `DefaultCallsite`, returned by 38 functions |

Each metadata value covers all dependencies of the crate, so the matches also fix the version and features of every
crate listed in [units.tsv](units.tsv) (40 compilation units). Notable values:

- proc-macro2 1.0.101, quote 1.0.36, unicode-ident 1.0.12, syn 3.0.3 (with `full`), serde_derive 1.0.229;
- serde and serde_core 1.0.229 with `rc`; bytes 1.11.1 with `serde`; smallvec 1.13.2 with `serde` and `const_new`;
- once_cell 1.21.4 with `critical-section` and `portable-atomic`, so critical-section 1.2.0 and portable-atomic 1.10.0
  are in the graph; tokio-macros 2.7.2, mio 1.2.2, socket2 0.6.4 and lock_api 0.4.14 for tokio.

Metadata does not hash the source text. A changed copy with the same version and features would give the same values.

## Evidence

- [typeid.py](typeid.py) recomputes the TypeId of a non-generic struct or enum without rustc. `verify.py` first checks
  it against the three constants that the older packet rebuilt with rustc itself ([calibration.json](calibration.json)).
- [types.json](types.json) holds the definitions of the 11 types: path, constructor, field names and visibility, read
  from the http 0.2.12, tokio 1.53.1 and tracing-core 0.1.34 sources on the build box.
- The search inputs were chosen on one constant per crate (`InvalidMethod`, `JoinError`, `DefaultCallsite`). The other
  seven http types and `Elapsed` were computed afterwards with the metadata already fixed, and all matched.
- Control: `verify.py` changes the patch version of each of the 40 units, one at a time. Exactly the types that depend
  on the changed unit lose their match, and every unit is covered by at least one constant.

### The TypeId constants in the partial vendored-crates rows

`RE-002-i11389-partial-rows-classified` found 12 rows that differ only in paired 64-bit immediates and inferred that
they are TypeIds. That is now observed for 10 of the 12: the pair, joined low half first, is a constant that a
`type_id` function of #115 returns. [partial-row-typeids.json](partial-row-typeids.json) gives the function and the
size and alignment in the `dyn Any` vtable that holds it.

| Rows | TypeId | Value size, align | Type (inference) |
| --- | --- | --- | --- |
| 0x14da3d0, 0x16d0190, 0x29f6e50 | `57385430838578defb67b3c4dc85b252` | 32, 8 | h2 or hyper `ext::Protocol` (one Bytes-like field) |
| 0x14664c0 | `c4819385ca384900b9cd7895823b3623`, `6b7f4390e490f627d207369a6bc26e29` | 16, 8 each | axum `MatchedPath`, `MatchedNestedPath` |
| 0x2a8e250, 0x2a8e9e0 | `b9348dad7e193470c21886f1af417527` | 88, 8 | axum `OriginalUri` |
| 0x2cf0080 | `e63f47494b5b0df9826202c252b591c1` | 32, 4 | axum `ConnectInfo<SocketAddr>` |
| 0x29f7060 | `b95b15a990888aa5e847b1876808c267` | 64, 8 | not identified |
| 0x2e5ef30 | `a45c96f236732c6e97e3be6009ba7250` | 96, 8 | `HeaderCaseMap` of one hyper copy |
| 0x2e7a850 | `a0b6cf605cc1a8db60c4b0a171046df9` | 96, 8 | `HeaderCaseMap` of the other hyper copy |
| 0x29624c0, 0x2a5f020 | no `type_id` function returns their pairs | unknown | unknown |

`b9348dad…` is not `http::Uri` itself: with the proven http metadata that type has another TypeId (`a5aceb76…`).
The two `HeaderCaseMap` values differ, so two separately built hyper crates are linked. The binary's panic paths name
both `z_vendor/hyper` and `z_forks/hyper-fork`.

A row of this kind becomes equal when its generic code is built against a crate with the right metadata. h2, hyper and
axum are therefore the next units to prove. http, tokio, bytes, fnv, itoa, tracing-core, pin-project-lite and serde are
now fixed inputs for that.

## Searches without a hit

These exclude only the listed combinations.

- openssl 0.10.73 with openssl-sys 0.9.109 against `ErrorStack`: cc 1.2.55 to 1.5.1, pkg-config 0.3.27 to 0.3.33,
  bitflags 2.4.2 to 2.13.2 (18 versions), openssl-macros 0.1.1 with syn 2.0.60 to 2.0.119, no `vendored` feature.
- tokio-util 0.7.11 against `LengthDelimitedCodecError`, always with futures-core and -sink 0.3.30 or 0.3.31, slab
  0.4.9 (autocfg 1.1.0 to 1.5.1) and the proven bytes, tokio and pin-project-lite, with these feature sets:
  - `codec`, `io`, `io-util`, `net`, `time`, `compat` in every combination, without `rt` and `tracing`;
  - the same with `rt`, with futures-util 0.3.30 or 0.3.31 (`std` and `sink`, with or without `io`, `channel` and the
    macro) and syn 2.0.60 to 2.0.119: 1,244,160,000 combinations;
  - the same with `tracing`, with tracing 0.1.40 or 0.1.41, tracing-attributes 0.1.27, 0.1.28 or 0.1.30, log 0.4.21 to
    0.4.29 with `std` (with and without `serde`), and syn 2.0.48 to 2.0.119: 1,294,151,040 combinations.
- serde_json 1.0.151 and 1.0.152 against `serde_json::Error`: all sets of its seven optional features, memchr 2.8.1 and
  2.8.2, zmij 1.0.23, and for `preserve_order` indexmap 2.6.0 to 2.14.0 on hashbrown 0.15.2 to 0.17.1 (1,452,528 builds).

No single changed input stands out as the cause. `rt` together with `tracing` was not searched for tokio-util, and
neither were the `rayon`, `borsh` and `arbitrary` features of indexmap and hashbrown.

## Reproduce

```sh
python3 research/work-items/RE-002-i11389-typeid-lockfile-graph/verify.py    # offline, no Rust, about 1 s
python3 -m unittest tests.test_typeid_lockfile_graph_115
cd research/work-items/RE-002-i11389-typeid-lockfile-graph/search && \
  rustc +1.95.0 --edition 2021 -C opt-level=3 -o /tmp/tracing_core tracing_core.rs && /tmp/tracing_core
```

[search/](search) has the same computation in Rust for large searches (`typeid.rs`), the proven units as a starting
point (`known.rs`, which asserts the http and tokio values) and the tracing-core search as an example. It prints its
hit within two minutes; the full space takes longer. `offline.log` holds the output of the first two commands.
Tools: Python 3 and rustc 1.95.0 (59807616e), Linux x86-64. No network and no download is needed.

## Results and limitations

- 11 of the 100 TypeId constants that `type_id` functions return are newly explained by a crate graph. With the three older ones that is 14.
- Not proven: any version of h2, hyper, axum, tokio-util, tracing, futures-*, openssl or serde_json.
- hyper-fork is a path dependency. cargo hashes such a package differently, and its version is unknown.
- No gate is requested. Next question: which tokio-util, futures-util, tracing and indexmap builds give the `h2::Error`
  constant `fccaef4d219b50c2c30662e35728e033`?
