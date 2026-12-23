# RE-002-node115-data-locations

Target: node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Part of #11363. Follows `../RE-002-node115-data-objects/location-differences.tsv`.

## Question

The data-objects packet found registered windows whose code pairs with a rebuild and whose only data difference
is a panic `Location` (file, line, column). Does rebuilding the same harnesses with the crate releases that fit
#115 (`../RE-002-node115-data-objects/crate-releases.json`) make that data equal?

## Result

1,431 registered windows are location-only in the baseline rebuilds of the ten harnesses below.
**1,251 of them (1,154,310 code bytes) reference only data equal to the node in the release
variant** (`data_equal` in [windows.tsv](windows.tsv)). No registry window was changed.

| Build | Location-only windows | data_equal in the variant |
| --- | ---: | ---: |
| alt-action-deserializers-harness | 604 | 497 |
| alt-trading-state-json-decoders-harness | 436 | 421 |
| node115-deps-wave-operations | 2 | 1 |
| node115-deps-wave-requests | 19 | 10 |
| node115-elf-json-small-map | 133 | 133 |
| node115-thinlto-std-vendor-census-sv2 | 167 | 135 |
| i3929-h2-tracing-log-census-harness | 23 | 13 |
| node115-vendor-census-build1 | 4 | 4 |
| node115-vendor-census-build2 | 1 | 1 |
| alt-top-state-trackers-harness | 42 | 36 |

By node crate (from windows.tsv): serde_json 1,062 of 1,071, tokio 64 of 69, indexmap 36 of 36, ruint 20 of 20,
futures-channel 18 of 18, hyper-fork 24 of 38, revm-precompile 6 of 15. Not fixed:

- 122 windows whose node location is `z_vendor/primitive-types/src/lib.rs:97:2`. The harnesses define their own
  `U256` (`alt_u256` and similar), so the location is in harness source. Using primitive-types 0.12.2 is a source
  change to the harness, not a release change.
- hyper: #115 has both `z_vendor/hyper` (0.14.29) and the private `z_forks/hyper-fork`. One remap per build cannot
  serve both, and the fork has other line numbers in exec.rs, io.rs, client.rs and body.rs.
- chrono (5), hashbrown 0.16.1 (4), memchr (2), matchit, percent-encoding, tokio-util, const-hex, socket2.
  matchit 0.7.3 and percent-encoding 2.3.1 were refused by cargo in sv2 because axum 0.8.4 needs newer ones
  (`variants/node115-thinlto-std-vendor-census-sv2/update.log`).

Release fits found here ([fits.tsv](fits.tsv), [fit.py](fit.py), fetched from crates.io): **indexmap 2.10.0**
(14 of 14 positions; no cached release fitted before) and **ruint 1.20.0** (32 of 32).

### The variants are not drop-in locks

197 registered windows that were data-equal in the baseline are not equal, or no longer pair,
in the variant (`equal_before_not_equal_after` in results.json). They are in sv2 (100), the h2 tracing census
(96) and alt-action-deserializers (1). The new tokio, h2 and serde_json releases change code generation for some
functions, and the hyper-fork remap is wrong for functions from public hyper. All registered windows keep their own
evidence. No owning packet's lock was changed, because that needs each packet's own verification, and these
results show that some of its windows would change.

| Baseline -> variant, registered windows not equal in the baseline | Windows |
| --- | ---: |
| callee -> callee | 6305 |
| callee -> equal | 16 |
| different -> callee | 19 |
| different -> different | 1429 |
| different -> equal | 1268 |
| different -> not paired | 23 |
| open -> different | 3 |
| open -> open | 36 |

## Method

[rebuild.py](rebuild.py) builds each harness twice on Linux x86-64 (Ubuntu 24.04, rustc 1.95.0, 4 jobs): as
committed, and with [variants.json](variants.json). A variant lists text edits to the harness manifests (an exact pin
or a `[patch]` line to a vendored copy) and the releases to pin with `cargo update --precise`. The resulting locks
are in `variants/<tag>/Cargo.lock` with `update.log`. The script restores every file it touched. It compiles objects
with `-C save-temps` and a no-op linker, as `../RE-002-node115-data-objects/build.py` does, remaps each crate's
source to its #115 directory (`z_vendor/<dir>`, and `z_forks/<dir>` for the listed forks), and runs that packet's
`compare.py`. [report.py](report.py) reads the 20 comparison pickles and the current registry.

A window is location-only when its function pairs with the node FDE outside relocation fields, compares at least
64 bytes outside them, and every data difference that `compare.py` explained is a location, the selection of
`location-differences.tsv`. `data_equal` means that in the variant every data object the function references,
recursively, equals the node's object at the node's address.

## Reproduce

```
python3 research/work-items/RE-002-node115-data-locations/rebuild.py --lock TAG...    # optional; needs the crates.io index
python3 research/work-items/RE-002-node115-data-locations/rebuild.py TAG...           # Linux x86-64, scratch checkout
python3 research/work-items/RE-002-node115-data-locations/report.py
python3 research/work-items/RE-002-node115-data-locations/fit.py indexmap 2.10.0
python3 -m unittest tests.test_node115_data_locations
```

The comparison pickles are under ignored `work/`. [offline.log](offline.log) has the build lines and the report output.

## Limits

This proves data equality for the listed windows in these rebuilds. It does not register data windows, does not
change any code window, and does not show that #115 used these exact releases beyond the fitted positions.
