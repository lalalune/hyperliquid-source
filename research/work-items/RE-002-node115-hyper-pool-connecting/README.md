# RE-002-node115-hyper-pool-connecting

- **Issue**: #11389 (vendored-crates; p13 functions taken by vendored-crates-p03)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo build --release --offline --locked`, `opt-level = 3`,
  `overflow-checks = true`, `lto = "thin"`, `CARGO_INCREMENTAL=0`, `RUSTFLAGS="-C save-temps"`, `tikv-jemallocator 0.6.0`
- **Pins**: h2 0.3.26, http 0.2.12, futures-util / futures-channel / futures-core 0.3.31, bytes 1.11.1, tokio 1.53.1,
  tracing 0.1.41 `[log]`, tracing-core 0.1.34, log 0.4.35 `max_level_off` (`harness/f16-body-cgu2/Cargo.lock`).
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`. No first-party credit, no gate change.
- **Claim status**: observation (static parsing and local rebuilds; the captured binary is never executed).

## Result

1 complete `.text` FDE that had no window, relocation-qualified (1,409 of 1,601 B raw-equal outside relocation
fields), Location-proven (`z_forks/hyper-fork/src/client/pool.rs:158` and `:166`), rebuilt from upstream hyper 0.14.16:

| Target FDE | Bytes | Raw-equal | Function |
| --- | ---: | ---: | --- |
| `0x2b0a820` | 1,601 | 1,409 | `hyper::client::pool::Pool<PoolClient<Body>>::connecting` |

## What decided the match

Observation (objdump of #115). Both direct callers of 0x2b0a820 (0x2afc571 in the connect_to
`FnOnce1::call_once` 0x2afc480, and 0x2b675f5 in `Lazy::poll` 0x2b674f0, registered as node115-i3929-hhw2-2b674f0)
pass the inner `Arc` pointer of `Pool { inner: Option<Arc<..>> }` by value in `rsi` (`mov r15,[rbx+0xc0]`), not
the address of the field. The f16-vtbin lane of
[RE-002-node115-hyper-fork-sweep](../RE-002-node115-hyper-fork-sweep/README.md) (default units) passes the address
(`lea r15,[rbx+0xc0]`) and its three copies (Body, Full, Empty) are 1,577 B.

Inference. LLVM argument promotion rewrote `&self` because every caller of the function sits in its module.
Search (sweep.log holds the size listings of each scratch build; only the matching lane is rebuilt by
reproduce.py): with all three body types, the bin crate at 2, 3, 4, 5, 6, 7, 8, 10 and 12 codegen units never gave a
1,601 B `connecting` (the three 1,601 B bodies at 3 units are `FnOnce1::call_once` copies; `connecting` is promoted there but 932 B with `(Scheme, Authority)::clone` kept out of line; with
`-C codegen-units=1` for every crate it is 901 B). With the Full and Empty clients disabled (1 to 14 and 16 units),
only 2 units gives the 1,601 B body.

Not matched here: the connect_to `FnOnce1::call_once` 0x2afc480 (1,634 B). Two scratch builds bracket it. The
1,633 B copy of the three-body build at 8 units differs from it only in the by-pointer call to `connecting`
(`lea` instead of `mov`, then the Arc release that follows). The 1,601 B copies of the three-body build at 3 units
(where `connecting` is promoted, 932 B) pass the pointer by value like #115, but call a helper for one
`Box<dyn ..>` deallocation (size / align computation) that #115 inlines. At 2 units with Body only,
`call_once` is inlined into its caller. No tested layout gives both.

## Lane

- `f16-body-cgu2` (`harness/f16-body-cgu2`): the `f16-vtbin` harness of RE-002-node115-hyper-fork-sweep (the
  `w_h1416` workspace of RE-002-i3929-h2-hyper-vendor-wave2: hyper 0.14.16, futures 0.3.31, `keep_vt` in the bin
  crate) with the `Full<Bytes>` and `Empty<Bytes>` client requests in `ex_client_2` behind `if false` and
  `[profile.release.package.hl_i3929_hhw2_bin16] codegen-units = 2`. This is a build device, not a claim about
  the node's crate layout.

## Reproduce

`python3 reproduce.py` (builds into `$TMPDIR/hpc`, writes offline.log), then `python3 census.py --verify`.
Test: `tests/test_hyper_pool_connecting_115.py`.
