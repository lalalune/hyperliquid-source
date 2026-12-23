# RE-002 · node115 p05: hyper-fork h1 Decoder Debug and two client-dispatch result drops

- Issue: #11390 (rust-core part p05). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read only, never executed.
- Result: 1 complete FDE that had no window match outside its relocation fields, 716 bytes (originally 3 FDEs / 776 B; see Withdrawn),
  664 equal before relocation, 29 relocation fields, every field resolved equal by the matcher
  (callee body, data or import name). Numbers: [offline.log](offline.log). Dependency code, no first-party credit, no gate change.

| Start | Bytes | Function | Component / dependency |
|---|---:|---|---|
| `0x2e8b3f0` | 716 | `<&hyper::proto::h1::decode::Decoder as Debug>::fmt` (hyper-fork) | foundation / vendored-crates |

## Build

[build.sh](build.sh) copies [harness](harness/) out of the checkout, runs its `setup.sh` (crates.io hyper 0.14.16 plus
`hyper-fork.patch`, hyper-tls 0.5.0; the harness of
[RE-002-i3929-p01-hyper-fork-client](../RE-002-i3929-p01-hyper-fork-client/README.md) unchanged apart from the profile and the
fetch step) and builds once with rustc 1.95.0, `-C save-temps`, release profile `lto = "thin"`, `overflow-checks = true`,
probe crate codegen-units 3 and **hyper codegen-units 1**.

```sh
p=research/work-items/RE-002-node115-p05-hyper-fork-fmt
bash $p/build.sh $TMPDIR/hf
python3 $p/census.py record $TMPDIR/hf/objects
python3 $p/census.py verify
python3 $p/census.py self-test
python3 $p/census.py rebuild DIR
python3 $p/register.py
```

`verify` and `self-test` need no build: they compare the committed bodies with the target. `rebuild` requires a second
build to give the same bodies and resolutions.

## Observations

- `0x2e8b3f0` is called from `0x2e8cb10` (428 B), whose strings are `Init`, `Continue`, `Body`, `KeepAlive`, `Closed`:
  hyper `proto::h1::conn::Reading` derived Debug. The harness `<Reading as Debug>::fmt` is 428 B too.
- The 716-byte body loads `*self` and then formats `Length(u64)` / `Chunked(ChunkedState, u64)` / `Eof(bool)`, the
  hyper 0.14.16 layout of `decode::Kind` (hyper 0.14.29 has `Chunked { state, chunk_len, extensions_cnt }`, a
  three-field struct variant), so the node code is the 0.14.16 fork, as the other hyper-fork packets found.
- With hyper at codegen-units 16 (cargo default) the wrapper is 591 B; at 2, 4 and 8 `Decoder::fmt` is 588 B. In those
  builds `<&bool as Debug>` stays out of line. Codegen-units 1 and 32 give 716 B; the committed build uses 1.
  These are the only counts tried.
- The two 30-byte drops match two harness functions with the same body:
  `drop_in_place::<Result<Result<Response<Body>, (hyper::Error, Option<Request<Body>>)>, oneshot::error::RecvError>>`
  and `drop_in_place::<UnsafeCell<Option<Result<Response<Body>, (hyper::Error, Option<Request<Body>>)>>>>`. The bytes
  do not say which node copy is which; the labels name both.

## Inferences and unknowns

- The `T` of `<&T as Debug>::fmt` is `Decoder` by the caller and the inlined body; the legacy symbol hash does not name it.
- Which codegen-unit count the node used for hyper is not established (1 and 32 both reproduce this function).

Withdrawn (2026-12-23)
- 0x2c947e0 and 0x2c948f0 (30 B each, the dispatch-result drops) were registered on main first by
  RE-002-i3922-hyper-fork-cg17-extras (ids node115-i3922-hfcg17-*), also compiled from source. To avoid
  crediting the same extent twice, this packet no longer records them; census.json, bodies.bin and the shard
  hold only 0x2e8b3f0. The observations about those two drops below stay as notes.
