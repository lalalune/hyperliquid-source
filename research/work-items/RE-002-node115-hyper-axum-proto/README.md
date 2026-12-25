# RE-002 #11389 · Hyper server cleanup with Axum connection information

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF and compiler object work only. No node, probe executable or network use.

The complete `.eh_frame` FDE `0x2aadfc0..0x2aae1a9` now matches 489/489 bytes
after placement. Replace only `node115-i3929-hse-2aadfc0` and keep the earlier
candidate intact. The older plain Router compiler section agrees on 394 raw
bytes, with 11 literal differences at offsets 39, 84, 94, 106, 210, 228, 249,
407, 444, 454 and 466. Each displacement in the target increases by 32.
The previous H1 dispatch witness at `0x2aaacd0` uses
`AddExtension<Router, ConnectInfo<SocketAddr>>`. The public Axum
`into_make_service_with_connect_info` API produces exactly this wrapper.
The fresh `ProtoServer` section matches 405 raw bytes and 393/393 literal
bytes. Fourteen PLT32 and ten GOTPCREL fields each have width four and addend
−4. No instruction changes, relaxed sequences, residual masks or copied
target bytes enter the placed candidate.

## Independent placement checks

The replay parses actual FDEs and clears all 489 subject bytes before
selecting symbols and computing signed little-endian displacements. The
witness and field lists in `records.json` give every source and destination.

* A unique 299-byte NewSvcTask cleanup at `0x2ab0860` calls ProtoServer
  at +125 (operand offset), drops the same extension service at +34 and
  fixes the Arc release slot at +166 and +281. The independently matched
  Server at `0x2aa9cd0` and Fallback at `0x2ac2330` agree on that slot.
  The task and Server also agree on unwind and panic destinations.
* The H1 Conn, H1 dispatch Server and pinned body drops have unique compiler
  matches of 269, 99 and 179 bytes. H1 dispatch supplies RouteFuture at +25
  and the extension drop at +54 and +81. All three supply the same allocator
  slot. The pinned `srv10` H2 State compiler body from
  `RE-002-node115-hyper-client-objects` has one 561-byte match. Its two
  prior unequal internal referents remain open.
* Sender has four matching 296-byte bodies. Only the 498-byte dispatcher at
  `0x2b01010` calls the pinned body at +406 and +474, the same H1 dispatch
  at +441 and one repeated Sender at +212 and +462. This selects
  `0x2ab1e00` over `0x14d5350`, `0x16ce6e0` and `0x2ab1cd0`.
  The 17,196-byte frame at `0x2a66330` cross-checks twelve disjoint calls
  including the same H2 State, Sender, H1 dispatch, RouteFuture, service and
  four references to the held-out cleanup.
* A direct library compilation did not emit the separate section. The
  unrooted service probe gave 471 and 649 bytes. Adding a Sender drop root
  gave 471 and 631 at 16 codegen units, 482 and 798 at eight, and only the
  matching 489-byte variant at four. Replay rejects every single-byte
  literal flip and omission, every +8 field perturbation, all alternate
  Senders and every placed byte flip.

## Offline replay

Use Rust 1.95.0, LLVM 22.1.2 and pyelftools. The dependency input is the
committed W6 manifest and lock, including Hyper 0.14.29, Axum 0.6.20,
Tokio 1.53.1, bytes 1.11.1 and tikv-jemallocator 0.6.0. Reuse the W6 release
deps directory when available. A clean build can use the first command.
The replay invokes unmodified rustc with `--emit=obj`, ThinLTO, opt-level
3 and overflow checks enabled. The direct library control uses one unit
without LTO. Only native compiler sections enter the raw pool.

```sh
w=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness/w6_h2_hyper_tokio_exact
d=research/work-items/RE-002-node115-hyper-axum-proto
b=work/target/w20-unattributed-a/w6_h2_hyper_tokio_exact
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$w/Cargo.toml" --target-dir "$b"
PYTHONPATH=tools python3 -B "$d/rebuild.py" "$b/release/deps"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

This establishes one linked cleanup. It leaves the complete server,
application route selection, dependency build provenance, helper internals,
whole-ELF equality and all full-scope acceptance gates open.
