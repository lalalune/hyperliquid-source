# RE-015 · #3909 · The `global_constants` CGU compiled from `src/global-constants`

- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: rustc/cargo 1.95.0, `opt-level=3`, `lto="thin"`, `overflow-checks=true`, tikv-jemallocator 0.6.0
- **Question**: do the library sources, not a private harness copy, reproduce the node CGU?
- **Static only**: the node is read and the probe is built. Neither is executed.

## Result

The [cgu-order packet](../RE-015-node115-constants-cgu-order/README.md) matched a copy of the crate
kept in its harness. `src/global-constants` had a hand-written JSON parser instead of serde_json and
different function boundaries. It now holds the matched sources, and [harness/](harness/) links it by path.

| Check (comparators of the earlier packets, unchanged) | Result |
| --- | ---: |
| CGU functions `0x1772f80..0x1778ad7`, relocation-qualified | 40/40 (23,050 B) |
| Same position, relative offset, and padding | 40/40, 40/40, 333 B |
| References between CGU functions | 85/85 |
| CGU rodata, relro and `AwsName` table | 3,984 B, 0 mismatches |
| Unwind: FDE pairs / LSDAs equal | 44 / 19 |
| Reference census: fields / targets | 475 / 203 |

These windows were already registered, so no byte credit is added. "Relocation-qualified" masks rel32
and RIP-relative fields, which are then checked as destination pairs.

## What the node constrained

Each row is a build that failed before the correction next to it.

| Source difference | Effect | Correction |
| --- | --- | --- |
| The `aws_name.rs:213` guard did not touch `STATIC_CONFIG` | closures `0x1774bf0` and `0x1774c80` absent from the `aws_name` segment, 5/40 in position | the guard forces the config first |
| `Chain` and its serde derive defined outside the crate | 40/40 code, 29 rodata bytes wrong at `0x482104..0x482150` (`enum Chain`, variant names) | `Chain` lives in `global_constants` |
| `StaticConfig::new` not `#[inline]` | emitted under its own symbol, out of order | inlined into the `LazyLock` closure; `24:9` is then ordinary method indentation |
| memchr 2.8.3 | `0x1775ee0` and `0x1776c20` unmatched | memchr 2.8.2, as found by the [residual-pair packet](../RE-015-node115-constants-serde-json-residual-pair/README.md) |

The guard is also visible in its consumer. At `0x2e12c56` and `0x2e12fcc` the monitor `0x2e11b00` loads
`0x64e0918` (`STATIC_CONFIG`), tests the `Once` state at `+0x50`, and only then compares the chain byte
`[r14+0xbd5]` with `Local`. Neither site reads the config for other chains. This corrects the crate,
whose guard tested the chain without initializing the config. Whether the function returns a value that
both callers drop is still unknown.

## Crate layout

`node-json` is an optional feature: serde, serde_json 1.0.152 and strum 0.26.2. `hl-node` enables it, so
its configuration is read by serde_json. The other crate roots (36 resolve offline) lock `global-constants`
without serde; they keep the dependency-free grammar model, and their locks resolve unchanged.
`tests/json_paths.rs` compares the model with serde_json over a fixed corpus.

## Not covered

- `hl-node` resolves serde_json 1.0.154 and memchr 2.8.3 through its own patches, so the two error
  helpers above would not match in that binary. The match is for this harness.
- The derives of strum are written out by a macro. Only `strum::ParseError` comes from the crate.
- `read_conf` is a placeholder name. `scheduled_factor` and `scratch_name_pair` sit in this crate, but
  their node bodies are outside this CGU and are not compared here.
- FDE `0x1774dd0` has four more trailing `DW_CFA_nop` bytes in the node.
- Absolute placement, `0x2e11b00` itself, and the component's function denominator. Identity stays false.

## Reproduce

```sh
p=research/work-items/RE-015-node115-constants-crate-identity
python3 $p/verify.py                     # records against the node and the crate sources
CARGO_HOME=$(mktemp -d) python3 $p/verify.py --rebuild   # vendored crates only
python3 -m unittest tests.test_constants_crate_identity_115 -v
(cd src/global-constants && cargo +1.95.0 test --offline --locked --features node-json)
(cd $p && sha256sum -c MANIFEST.sha256)
```

The rebuild must agree with records.json except for symbol hashes and link addresses, which depend on
the checkout path. It was run in two directories.

Vendored crates are the unmodified crates.io sources (`.github` and ignore files omitted). Archive SHA-256:
serde_json 1.0.152 `1741ab7a6cc54a03a89b5d563ed60075c277d9e3cfa73ad0c1f23f23974703c6`,
memchr 2.8.2 `88904434abc2901f197fe8cc55f0445e7ded921dba5911dad2e2b39b48e663c4`,
strum 0.26.2 `5d8cec3501a5194c432b2b7976db6b7d10ec95c253208b45f83f7136aa985e29`.
