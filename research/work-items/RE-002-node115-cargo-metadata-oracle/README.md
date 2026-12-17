# RE-002: which cargo build produced the TypeId constants in node #115?

- Component: foundation (build provenance for all vendored crates). Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the three 128-bit constant matches; inference for what they say about the rest of the
  build. No window is registered and no gate changes. The node is only read as data.

## Result

The release profile of the node build, as far as cargo hashes it for registry crates:

```toml
[profile.release]
lto = "thin"
overflow-checks = true
strip = "symbols"   # or strip = true
# codegen-units, debug, panic, opt-level, debug-assertions: left at the release defaults
```

The crates were built without `--target`, with rustc 1.95.0 (59807616e), as ordinary crates.io packages
(`cargo vendor` with source replacement keeps the registry package id).

| Crate build | Type | TypeId stored in #115 |
| --- | --- | --- |
| shlex 1.3.0, features `default,std` | `shlex::QuoteError` | `78fc1d8e208bf91ab0918070417f0274` |
| rustc-hex 2.1.0, feature `std` only | `rustc_hex::FromHexError` | `0dcad6edd425eea17df3976bddda1337` |
| getrandom 0.2.15, feature `std`, with cfg-if 1.0.4 and libc 0.2.186 (`default,std`) | `getrandom::Error` | `e2400d1694070abe798cc891f915c99e` |

The getrandom match also fixes the exact versions and features of its two dependencies, because their metadata is part
of its own. libc 0.2.186 was published on 2026-04-23, so the lock file was last updated on or after that day. The release
signature on the binary is dated 2026-10-25; that is the upper bound for any crate version.

## Why a TypeId shows this

rustc derives a `TypeId` from the crate name, its `-C metadata` value, the compiler version and the type definition.
cargo computes `-C metadata` from the package id, features, every profile setting, the LTO mode, `rustc -vV`, the host or
target choice and the metadata of all dependency units. It hashes no absolute path and no `RUSTFLAGS`. A 128-bit match
therefore confirms all of those inputs together.

- [profile_sweep.py](profile_sweep.py) builds both crates under 2,400 profiles (LTO 5, codegen-units 3, debuginfo 5,
  strip 4, overflow checks 2, incremental 2, `--target` 2). They give 1,440 distinct TypeId values. Only the profile
  above hits, and both constants hit in the same run ([profile-sweep.log](profile-sweep.log)). `incremental` is the
  one swept setting that stays open: cargo ignores it for registry crates, so both values hit.
- [cargo_metadata.py](cargo_metadata.py) recomputes `-C metadata` without running rustc. On a 139-unit graph with build
  scripts and proc macros it gives the values that `cargo build -v` printed for every unit (`fixture-*`).
- [typeid_probe.py](typeid_probe.py) rebuilds a TypeId from a short stub of the type, so many version, feature and
  dependency combinations can be tested. Flipping one metadata bit loses the match (`verify.py --rustc`).
- [target-ids.txt](target-ids.txt) lists the 100 TypeId constants that #115 returns from `type_id` functions
  (234 functions), from [target_ids.py](target_ids.py). Constants compared inline are not in this list.

## What this changes for other packets

- A `movabs` or 16-byte constant that differs only because of a TypeId is reproducible. It needs the crate version,
  features and dependency versions of the node, not a vendored path. `RE-002-i3929-hyper-itoa-census` states the opposite
  for hyper; that inference does not hold in general.
- Setting `codegen-units = 16`, `debug = 1` or `--target` in a harness changes every crate hash, and with it
  symbol names and codegen-unit assignment. `codegen-units = 16` equals the default in effect but not in the hash.

## Limits

- Five crate builds are proven so far (three matched directly, two as dependencies). No other version follows from them.
- The profile is proven for crates.io packages. Per-package profile overrides, the settings of first-party crates and
  `incremental` for workspace members are not covered.
- `RUSTFLAGS` and `.cargo/config.toml` rustflags are not part of this hash and remain unknown.
- A search without a hit only excludes the versions and features it listed. Cargo unifies features over the whole graph,
  and `default` on `proc-macro2`, `quote` and `syn` depends on which other crates are present. An http search that assumed
  `default` there missed a real cargo build in a control, so check each search against a real build first.
- Next question: which versions and features do http, openssl, serde_json, h2 and hyper need to give their
  constants in `target-ids.txt`?

## Reproduce

```sh
python3 research/work-items/RE-002-node115-cargo-metadata-oracle/verify.py           # offline, no Rust needed
python3 research/work-items/RE-002-node115-cargo-metadata-oracle/verify.py --rustc   # rebuilds the TypeIds
python3 research/work-items/RE-002-node115-cargo-metadata-oracle/profile_sweep.py    # downloads two crates, ~6 min
```

`offline.log` holds the output of the first two commands.
