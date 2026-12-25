# RE-002 #11387: which hl-node lock entries must change for node #115, and which features are certain?

- Component ID: `RE-002` (public dependency lock, issue #11387).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: package manifests, the lock and the TypeId builds are observations. Feature bounds are inferences
  from Cargo's rules (one release per compatible range, one union of features) and from the version table.
- Scope included: the 131 rows of `RE-002-i11387-crate-version-table`, and the 95 third-party packages of
  `src/hl-node/Cargo.lock`.
- Scope excluded: private forks, package source text, a node build. The lock was not changed when this was first written;
  since then `RE-002-i11387-cfg-if-const-hex-builds` set cfg-if 1.0.4, and the counts below include that change.

## Method

A crate that #115 surely contains also builds its required dependencies, with at least the features it asks for
(`on`). A feature is ruled out (`off`) if it would ask a dependency for something outside the feature list that a
`TypeId` constant proves. `bounds.py` repeats both rules until nothing changes. A row with several candidate
releases adds only what all of them share. `witnesses.json` adds 23 features that other packets read from #115, and
`RE-002-i11387-cfg-gate-features` adds the 54 that source gates prove.
Seven of them rest on function order: `RE-002-i11391-unset-codegen-units` and `RE-002-i11391-unset-second-set`;
`asm-keccak` of alloy-primitives rests on the call evidence of `RE-002-i11387-missing-row-parents`,
and nine features of revm-context on the `CfgEnv` offsets of `RE-002-i11389-revm-optional-cfg` (its `cfgflags.py` was run again).

`manifests.json` holds the dependency and feature tables of 2,442 releases, from package archives and the crates.io
index files cached on the project machines. Nothing was downloaded. 75 releases are absent. For 41 of them `neighbours` names the
nearest cached releases, below and above where there are both. What both ask for is taken to hold for the absent release, with only
the compatible range of each requirement. The 11 rows that use this have `from_neighbours` in `join.json`; it is an inference.

## Result 1: features of the 131 rows (`join.json`, `node_rows`)

| State | Rows | Meaning |
| --- | ---: | --- |
| `typeid` | 58 | full list proven by a `TypeId` constant |
| `closed` | 4 | every declared feature is on or off: log-mdc, num_cpus, rmp-serde, threadpool |
| `bounded` | 67 | 115 features on, 43 off, 493 open |
| `several_ranges` | 2 | the candidates span incompatible ranges: axum-extra, curve25519-dalek-ng |

The `TypeId` rows include the builds of `RE-002-i11389-typeid-http-stack` and the second step of
`RE-002-i11387-typeid-version-rows`. They test this packet: 27 of the rows had
only bounds here before. All of their 42 features on and 7 off agree with the proven lists.

No requirement contradicts the version table. One row can shrink: const-oid is 0.9.2 to 0.9.6, because der 0.7
needs `^0.9.2`. The table is not changed for it here.

## Result 2: the 95 third-party packages of the lock (`join.json`, `lock_packages`)

| Verdict | Packages |
| --- | ---: |
| `agrees`: the one release #115 can have | 36 |
| `compatible`: in the range that #115 allows | 5 |
| `must_change`: linked, another release is proven | 15 |
| `unknown`: linked, no evidence names a release | 8 |
| `agrees_host`, build time only | 5 |
| `must_change_host`, build time only | 10 |
| `unknown_host`, build time only | 16 |

| Must change (linked) | Lock | #115 |
| --- | --- | --- |
| bitflags | 2.13.2 | 2.13.1 |
| const-hex | 1.20.0 | 1.14.0 or 1.14.1 |
| futures-task | 0.3.34 | 0.3.31 |
| getrandom | 0.2.17 | 0.2.15 |
| libc | 0.2.191 | 0.2.186 |
| log | 0.4.35 | 0.4.22 |
| memchr | 2.8.2 | 2.7.4 |
| mio | 1.2.5 | 1.2.2 |
| openssl, openssl-sys | 0.10.73, 0.9.109 | 0.10.72, 0.9.107 |
| pin-project-lite | 0.2.19 | 0.2.14 |
| pin-utils | 0.1.1 | 0.1.0 |
| serde_json | 1.0.152 | 1.0.151 |
| socket2 | 0.6.5 | 0.6.4 |
| twox-hash | 2.1.5 | 2.1.3 |

const-hex is refused by Location evidence, the others by `TypeId`.

Must change at build time: autocfg 1.3.0, cc 1.4.2, find-msvc-tools 0.1.10, jobserver 0.1.31, pkg-config 0.3.30,
proc-macro2 1.0.101, quote 1.0.36, syn 2.0.106 and 3.0.3, unicode-ident 1.0.12. They are not linked, but Cargo hashes
their builds into the metadata of the crates that use them, so `TypeId` constants of #115 depend on them. Whether
they also change machine code is not tested. For this reason **no package is sorted as "cannot matter"**: every
package of the lock is built for Linux x86-64, and none of the 16 `unknown_host` packages is shown to be harmless.

Unknown (linked): cpufeatures 0.3.1 (#115 has 0.2.x), libz-sys, lz4-sys, rustc-hash 2.1.1, snap, strum, zerocopy, zstd-sys. Some come from first-party code, which this method cannot see.

Of the twelve conflicts that `check_lock.py` reports, seven are must-change entries (const-hex, memchr, mio, openssl,
openssl-sys, serde_json, socket2). The other five are not wrong pins: #115 has a further release of a crate
that the lock holds once (secp256k1 0.30 and 0.31, secp256k1-sys 0.11, socket2 0.4.10 and 0.5.7).

95 table rows are absent from the lock. For 67 a known crate of #115 needs them (`needed_by`). For 28 none
does, so first-party code or a crate that is not in the table must bring them (sorted in `RE-002-i11387-missing-row-parents`).

## Result 3: features the lock lacks

`features_missing` lists features that are certain in #115 and off in hl-node, for 14 linked packages, for example serde_json
`preserve_order`, bytes `serde`, serde `rc`, smallvec `const_generics`, `const_new`, `serde` and `union`, tokio
`full`, chrono `clock`, once_cell `critical-section` and `portable-atomic`. twox-hash has `xxhash3_64` and `xxhash64`
in hl-node, and #115 does not. `preserve_order` changes the map type of `serde_json::Value`, and `union` the layout of
`SmallVec`, so harnesses that hold these types must set them.

## System libraries

No new evidence, only the status. `RE-002-i11391-hl-node-link-layout` finds all seven `DT_NEEDED` libraries, in
another order, and 50 of 53 version pairs. `RE-002-i11387-pair23-B-libc-tls-xrefs` explains all eight pairs that were missing
before. The three that remain are GLIBC_2.5 `splice` and GLIBC_2.27 `copy_file_range`, both from `std::fs::copy`, and
GLIBC_2.6 `__sched_cpucount` and `sched_getcpu` from jemalloc, which the lock does not contain.

## Reproduce

```
p=research/work-items/RE-002-i11387-lock-feature-join
python3 -B $p/verify.py                 # about 3 minutes, raw output in offline.log
python3 -m unittest tests.test_i11387_lock_feature_join
```

After a change of `src/hl-node/Cargo.lock`: `join.py --record` (cargo 1.95.0, offline), then `join.py`.
`extract.py` rebuilds `manifests.json` and needs the package caches of the project machines.

Controls: the feature lists of 85 proven crates are hidden, one at a time and all together, and derived again from
the other crates and the features read from the binary: 146 and 134 features, none wrong. Each of the 146 is then
removed from its proven list, and each removal is reported. The neighbour rule is tested on every cached release that has cached
neighbours: in 11 of 19,062 cases the release lacks something that both neighbours share.

## Limitations

- `on` is a lower bound. First-party code can enable more. `open` features are undecided, not off.
- A patched package under a known version would not be seen.
- `join.json` belongs to the lock with the SHA-256 in `hl-node-graph.tsv`; `join.py --check` says if it moved on.

Next step: the linked releases that the project machines hold (futures-task 0.3.31, pin-utils 0.1.0, serde_json 1.0.151, and const-hex
1.14.1, for which see `RE-002-i11387-cfg-if-const-hex-builds`). The other eleven first need a download.
