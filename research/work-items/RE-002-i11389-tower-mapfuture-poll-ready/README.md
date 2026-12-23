RE-002 node 115: tower 0.4.13 MapFuture::poll_ready at 0x2e4c670 and 0x2e4c680 (issue 11389)
==============================================================================================

- Component `foundation`, dependency `vendored-crates` (upstream tower 0.4.13 and axum 0.6.20, MIT); not first-party credit.
- Target `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data only.

Observations (`build.log`, `offline.log`)
- `harness/` (axum 0.6.20 `MethodRouter::new()` routed into a `Router`, tower 0.4.13, Rust 1.95.0, release,
  ThinLTO, 16 codegen units) emits `<tower::util::map_future::MapFuture<S,F> as Service<R>>::poll_ready` as the
  3-byte body `31 c0 c3` (`xor eax,eax; ret`, i.e. `Poll::Ready(Ok(()))`). `bodies.bin` holds those 3 bytes.
- #115 has 3-byte `.eh_frame` FDEs with the same bytes at 0x2e4c670 and 0x2e4c680. Each is the only `.rela.dyn`
  RELATIVE target at offset +24 (poll_ready) of a tower `BoxCloneService` trait-object vtable
  (drop, size, align, poll_ready, call, clone_box):
  - 0x6451398: drop null, size 0, align 1 (a ZST service); call = 0x2e4c7d0, already registered as tower 0.4.13
    `MapFuture::call`; clone_box = 0x2e332d0, already registered as the HTTP 405 fallback boxed clone.
  - 0x6451368: drop thunk 0x2deb7d0, size 32, align 8; call 0x2e4c690 and clone_box 0x2e332e0 are already registered
    as the RPC route service call and clone (`fp-evm-rpc`).

Inference
- axum 0.6.20 `Route::new` (0.7.5 and 0.7.9 have the same body, inside a mutex) boxes `svc.map_response(IntoResponse::into_response)` with `BoxCloneService::new`, which
  wraps it in `MapFuture`. 0x6451398 is that box for the MethodRouter default 405 fallback (`service_fn` closure,
  all ZSTs), so 0x2e4c670 is the same generic instance the harness compiled.
- 0x2e4c680 is the sibling instance for the 32-byte RPC route service S. S was not rebuilt here; the window reuses the
  harness body because every inner `poll_ready` that returns `Ready(Ok(()))` compiles to these 3 bytes.
  Its source_kind says so.

Registered: 2 byte windows, 6 B raw-equal, ids `node115-i11389-tower-mapfuture-poll-ready-2e4c670` and `-2e4c680`.
Reproduce: `python3 match.py` (reads files only, writes census.json). Rebuild the body: copy `harness/` to a scratch
dir and run the commands in `build.log`.
Unknowns: the axum release that owns these boxes (tower 0.4 BoxCloneService means axum 0.6 or 0.7; the harness used
0.6.20 and the 3-byte body does not distinguish them; #115 also links axum 0.8.4 code elsewhere); the concrete type of S in 0x6451368; the two vtables are not registered as data windows here.
