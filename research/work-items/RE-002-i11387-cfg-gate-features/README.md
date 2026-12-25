# RE-002 #11387: which cargo features do the cfg gates around code and strings of node #115 prove?

- Component ID: `RE-002` (public dependency lock, issue #11387).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: the Locations, strings and source gates are observations. A feature state is an inference from them.
- Scope included: the 131 rows of `RE-002-i11387-crate-version-table`.
- Scope excluded: versions, private forks, changes of `src/hl-node`, byte windows.

## Method

Crates put code behind `#[cfg(feature = "..")]`. A panic Location of #115 names the file, line and column of a token in the package source.
If that token stands behind a gate, the gate held when #115 was built. `gates.py` reads the module tree and the gates of a package
(attributes on items, blocks, arms and `mod` lines, `#![cfg]`, and macros such as `cfg_client!` of hyper and `cfg_fs!` of tokio). The test, documentation
and platform conditions are known, so a feature is

- **on** if the gate cannot hold without it, and **off** if it cannot hold with it (code under `not(feature = "..")`).

String literals and names of types and variants (which `Debug` prints) are used the same way, with stricter rules: the text has at least 10 characters, stands only behind that gate in its
crate, is not part of a longer text there, and occurs in no other of the 497 searched packages, in no Rust standard library archive and in no
source path of the binary. Strings of hyper and alloy-evm are not used, because hyper-fork and reth-rpc-eth-types can hold the same text.

## Result

`witnesses.json` has 54 rows. 31 of them were already known, mostly from package manifests, and all 31 agree. New for the feature join:

| Crate | Read from #115 | Where |
| --- | --- | --- |
| serde_json 1.0.152 | `float_roundtrip` off | Location `src/de.rs:725:21` |
| rust_decimal 1.36.0 | `legacy-ops` off | 52 Locations in `src/ops` |
| secp256k1 0.30.0 and 0.31 | `global-context`, `std`, `alloc` on | `src/context.rs:48:18` in both |
| hyper 0.14.29 | `http1` on | 121 Locations |
| log4rs 1.3.0 | `console_appender`, `size_trigger`, `threshold_filter` on; `gzip` off | strings, e.g. the error text for a missing `gzip` feature |
| alloy-primitives, alloy-eips, alloy-rpc-types-eth, indexmap | `serde` on; alloy-eips also `kzg-sidecar` | strings; for alloy-rpc-types-eth `src/filter.rs:1072:21` |
| primitive-types 0.12.2 | `impl-serde` on | `src/lib.rs:97:2` |
| bs58 0.5.1 | `alloc` on | 3 Locations |
| blst 0.3.17 | `no-threads` off | 2 Locations, thread pool code |
| curve25519-dalek-ng 4.1.1 | `u64_backend` on | 66 Locations |
| arc-swap 1.7.1 | `experimental-thread-local` off | 2 Locations |

`RE-002-i11387-lock-feature-join` takes these rows and derives more from them. In its result serde_json is now closed:
`alloc`, `default`, `indexmap`, `preserve_order`, `raw_value`, `std`, `unbounded_depth` on, `arbitrary_precision` and `float_roundtrip` off.

## Controls

- **Crates with a proven feature list** (31, by `TypeId`): 342 gated Locations, none contradicts the list. 103 strings passed the rules, and none is wrong.
- **Why the string rules are needed:** among strings that another package has too, 17 of 81 would have given a wrong state, for example
  `disabled backtrace` for anyhow, which comes from the standard library. `rejected.tsv` lists the refused texts.
- `RollingFileAppender` contains `FileAppender`; without the rule on longer texts log4rs `file_appender` would have come out as on,
  against the function order that `RE-002-i11391-unset-second-set` found.
- `observe.py --check`: each row with the opposite state, and each with a moved line or changed text, is refused (108 of 108).

2,688 Locations were looked up; 14 match no token: 13 of serde_core, whose modules are declared inside a macro, and 1 of bzip2-sys.

## Reproduce

```
python3 -B research/work-items/RE-002-i11387-cfg-gate-features/observe.py --check
python3 -m unittest tests.test_i11387_cfg_gate_features
```

`--check` needs the binary and the recorded gates only. `--record DIR...` reads the package sources again (cargo registry `src`, vendor
directories; about five minutes). Nothing was downloaded: the sources are cached archives of the project machines.

## Limitations

- A gate shows nothing about features whose code has no Location and no distinct string. Such a feature is open, not off.
- A string can still come from a package that is on none of the machines, above all reth and other alloy crates.
- Of a row with several candidate releases only the cached ones were read (`read`). For alloy-consensus and alloy-eips no
  candidate is cached, and the releases on both sides (2.1.1, 2.5.0) were read; a state counts if both agree.
- Files with tabs: the Locations count a tab as one column in some places and as four in others. Both are accepted.

Next step: `serde` and `std` of the revm crates and of nybbles, which have no gated Location: derived serde code or matched bodies can decide them.
