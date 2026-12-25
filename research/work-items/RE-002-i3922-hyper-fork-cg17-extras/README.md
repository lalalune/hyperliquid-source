# RE-002 · hyper fork encoder and response drops from the 17-unit TLS harness (#3922)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically and never executed.

## Result

Three uncompared `.text` FDEs now have a same-length compiled comparison window, equal outside
relocation fields, with every callee reference equal (3,612 B, 3,219 B raw-equal, 2 distinct bodies):

| Start | Bytes | Function | Caller |
|---|---:|---|---|
| `0x14f9dd0` | 3552 | hyper 0.14.16 (node fork) `proto::h1::encode::Encoder::encode_and_end` | `0x14ddb10` (hyper, 17,202 B) |
| `0x2c947e0` | 30 | `drop_in_place::<Result<Result<http::Response<hyper::Body>, ..>, ..>>` | tokio `oneshot::Receiver` poll `0x2ce2a40` |
| `0x2c948f0` | 30 | same body | `ArcInner` drop `0x2c94750` |

Attribution: upstream code. `0x14f9dd0` is `dependency = "vendored-crates"` (hyper fork, MIT); the two
drops are `dependency = "rust-core"` drop glue. Component `foundation`, as for the callers' registered
windows. No first-party credit, no gate change.

## What the build shows (observation)

* The build is the `RE-002-i3922-openssl-bio-new` harness (the `RE-002-i3929-p01-openssl-bio` harness
  with `[profile.release.package.hl_hf_probe] codegen-units = 17`); the harness files here are a copy.
  The objects are the ones that packet's offline.log builds.
* Reference status: 44 callee-equal, 39 data-equal, 2 import-equal, 14 panic Locations equal (13 below
  the crate path). One data reference is not in the build objects. No callee or data differs.
* Control: the same matcher on the 16-unit build of the same harness gives none of these three windows
  (offline.log).
* The scan that found them used `match.py` with owner rules for all crates of the harness; 17 more
  matched FDEs from that scan were already registered on main (`node115-hhinst-*`) and are not
  registered again.

## Reproduce

    cd research/work-items/RE-002-i3922-hyper-fork-cg17-extras/harness
    bash setup.sh
    CARGO_TARGET_DIR=$TGT RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline
    cd .. && python3 match.py --generate $TGT/release/deps --packet .
    python3 match.py --packet .
    python3 tools/register_census_delta.py research/work-items/RE-002-i3922-hyper-fork-cg17-extras

`match.py` is the `RE-011-i3922-forwarder-timeout-poll` matcher (jump-table check, per-window
components). All numbers are in [offline.log](offline.log).
