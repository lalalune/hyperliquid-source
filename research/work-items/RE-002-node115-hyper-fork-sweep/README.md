# RE-002-node115-hyper-fork-sweep

- **Issue**: #11389 (vendored-crates; p13 functions taken by vendored-crates-p03)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo build --release --offline --locked`, `opt-level = 3`,
  `overflow-checks = true`, `lto = "thin"`, `CARGO_INCREMENTAL=0`, `RUSTFLAGS="-C save-temps"`, `tikv-jemallocator 0.6.0`
- **Pins** (all lanes): h2 0.3.26, http 0.2.12, futures-util / futures-channel / futures-core 0.3.31, bytes 1.11.1,
  tokio 1.53.1, tracing 0.1.41 `[log]`, tracing-core 0.1.34, log 0.4.35 `max_level_off`. Each Cargo.lock is in `harness/`.
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`. No first-party credit, no gate change.
- **Claim status**: observation (static parsing and local rebuilds; the captured binary is never executed).

## Result

2 complete `.text` FDEs that had no window, 1,268 B, relocation-qualified (1,093 B raw-equal outside relocation
fields), each Location-proven, both `<h2::SendStream<SendBuf<B>> as hyper::proto::h2::SendStreamExt>::on_user_err`
of the hyper fork (an impl of a hyper trait, so it lives in hyper; rebuilt from upstream hyper 0.14.16):

| Target FDE | Bytes | Raw-equal | Lane | Locations referenced in #115 |
| --- | ---: | ---: | --- | --- |
| `0x2b913d0` | 634 | 545 | f16-vtbin-cgu1 | `z_forks/hyper-fork/src/proto/h2/mod.rs:230` |
| `0x1708e70` | 634 | 548 | f16-vtbin | `z_forks/hyper-fork/src/proto/h2/mod.rs:230` |

The same census, run before a rebase, also matched `Conn::maybe_notify` 0x2afe020, `Dispatcher::poll_flush`
0x2b01550 and futures-util `Map::poll` 0x16d6cc0. Those extents were registered meanwhile from compiled builds by
[RE-002-node115-hyper-h2-instances](../RE-002-node115-hyper-h2-instances/README.md), so this census skips them and
they are not credited here.

## The TypeId constant (typeid.json)

[RE-002-node115-hyper-h2-instances](../RE-002-node115-hyper-h2-instances/README.md) refused these two bodies
because a constant they load differs (`.LCPI` at 0x454270). Observation (typeid_check.py, typeid.json): the constant
is the 16-byte value that `on_user_err` compares with `pcmpeqb`; in #115 the same constant is returned by five
14-byte `Error::type_id` functions, and every dyn Error vtable holding one of them has fmt slots that are windows
labelled `h2::error::Error` Debug/Display. So in #115 the constant is `TypeId::of::<h2::error::Error>()`. Inference: in the rebuild the
compared constant is the TypeId of the rebuild h2::Error (the hyper source of this function downcasts the error to
h2::Error); this side is not separately logged. A TypeId is a hash that depends on the build identity of the
crate, so it differs between any rebuild and #115 while the type is the same. The window labels say so.

## The build device: a vtable for the error drops

Observation. Without the device the nearest bodies differed only where #115 passes a pointer to the error
(`lea rdi,[rsp+X]`) to `drop_in_place::<hyper::Error>` (0x2aaf970, 208 B) and `drop_in_place::<std::io::Error>`
(0x2ab0780, 209 B), where the rebuild passed the loaded value (`mov rdi,[rsp+X]`). #115 has both variants of the
io::Error drop (206 B by value and 209 B by pointer, one copy per codegen unit), so the variant is decided per unit.

Inference. LLVM argument promotion rewrote the unit-local drop copies because every use was a direct call; a
function whose address is taken is not promoted. In #115 the units holding these functions take the addresses of
the drops, most likely through the `dyn Error` vtable of a boxed `hyper::Error` / `io::Error`.

Device. The f16 lanes box both errors as `Box<dyn std::error::Error + Send + Sync>` (`keep_vt` in
bin_h/src/main.rs, the crate where the w_h1416 workspace instantiates the hyper generics). This is a build device,
not a claim about where the node boxes the errors.

## Lanes

- `f16-vtbin`: the `w_h1416` workspace of
  [RE-002-i3929-h2-hyper-vendor-wave2](../RE-002-i3929-h2-hyper-vendor-wave2/README.md) (hyper 0.14.16, the base
  of z_forks/hyper-fork: its pool.rs, client.rs and dispatch.rs Location lines fit 0.14.16, not 0.14.17+ or
  0.14.29), with futures 0.3.31 instead of 0.3.34 (versions.tsv) and `keep_vt` in the bin crate.
- `f16-vtbin-cgu1`: `f16-vtbin` with the bin package at `codegen-units = 1`.
- `axum-cgu1`: axum 0.6.20 + hyper 0.14.29 server, package `codegen-units = 1`, both errors boxed in `serve`. It gave
  only `maybe_notify`, now covered elsewhere, so no window here comes from it; it stays as the recipe of that result.

## Negative results (scratch builds, not logged here)

- Unchanged w_h1416, the https-client lane of RE-002-node115-hyper-h1-single-io, w_h1416 with futures 0.3.31, and an
  https-client lane with `keep_vt` in main.rs gave no new window.
- Still differing: `FnOnce1::call_once` for the HTTPS `connect_to` 0x2afc480 (1,634 B; build 1,633 B without the
  device, 1,600 B with it), `Pool::connecting` 0x2b0a820 (1,601 vs 1,577 B), z_vendor `Dispatcher::poll_flush`
  0x2b01210 (825 B; the axum lanes give 436 + 444 B out of line or 5,782 B inlined).

## Reproduce

```
python3 research/work-items/RE-002-node115-hyper-fork-sweep/reproduce.py
python3 tools/register_census_delta.py research/work-items/RE-002-node115-hyper-fork-sweep
```
reproduce.py builds the three lanes under the TMPDIR directory (subdirectory hfs), runs `census.py --generate`,
`--verify` and `typeid_check.py`, and writes `offline.log` (raw log of those commands; build paths shown as `<tmp>`).
