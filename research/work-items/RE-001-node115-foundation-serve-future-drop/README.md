# RE-001 3906: drop of the node startup serve future at 0x2a98d90 (33 B)

Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is never executed. Component node-runtime: the two callers are 0x2a9126d inside 0x2a911a0
(base/src/lu.rs boxed spawn of a 0x280-byte future, registered node115-fp-lu-boxed-spawn-2a911a0) and 0x2aef3b5
inside 0x2aeaef0, a 22,372-byte node startup function (strings "starting node", "failed to load node config",
"/info", "EVM JSON-RPC"). Claim: one window, equal outside its 2 relocation fields. Layout stand-in types; no
gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (std only, no crates):

    d=research/work-items/RE-001-node115-foundation-serve-future-drop
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    python3 "$d/verify.py" --build
    python3 "$d/verify.py"

The first command runs build.sh twice (rustc on main.rs, thin LTO, 4 codegen units, -Csave-temps) and compares with
the committed census; the second checks the committed body against 115 without building. offline.log holds the
commands and outputs.

## Target observations (verify.py, census.json)

- 0x2a98d90 to 0x2a98db1 is one complete .eh_frame FDE of 33 bytes, called from 0x2a9126d and 0x2aef3b5.
- It reads the state byte at +0x278: state 0 tail-jumps to 0x2ab04c0 on +0x0, state 3 tail-jumps to 0x2aa9cd0 on
  +0xc0, every other state returns. That is the drop glue of an async block in its unresumed state (upvar at +0x0)
  and suspended at its only await (awaited future at +0xc0).
- 0x2ab04c0 is registered as node115-w20-unattributed-a-2ab04c0, whose label names
  drop_in_place::<axum::routing::RouterInner<()>>; 0x2aa9cd0 is node115-w2-thinlto-2aa9cd0, whose label names
  drop_in_place::<hyper::server::server::Server<hyper::server::tcp::AddrIncoming, axum::routing::into_make_service...>>.

## Source and inference

main.rs: serve(router) = async move { Server::serve(router).await }, with std-only stand-ins Router (0xc0 bytes) and
Server (0x1b8 bytes, owns the Router) whose drop glue has a second consumer and stays out of line. The coroutine
layout then puts the upvar at +0x0, the awaited future at +0xc0 and the state byte at +0x278 (total 0x280, the size
the lu.rs spawn boxes). Inference: the node source is an async block that moves an axum 0.6 Router into
axum::Server::bind(..).serve(router.into_make_service()) and awaits it; the stand-in reproduces the layout, not
the axum or hyper types, and the callee bodies are not compared here.

## Comparison

verify.py requires an equal FDE length and equal bytes outside the relocation fields, records each PLT32 field with
the destination it decodes in 115, and flips every byte outside the fields as a control (25 of 25 rejected).
Result: 33 bytes, 27 raw equal, 2 relocation fields. No unwind or callee identity claim.

## Owner tag (2026-12-23)

RE-001 `owners.tsv.gz` proves 0x2a98d90 `sysroot:core` (class proved, rule `drop-slot`). Drop glue of node-runtime
values carries `dependency: rust-core` and keeps component node-runtime (the rule of
RE-012-node115-node-runtime-function-inventory, "Drop glue tagged rust-core"), so the window now has that tag and is
not first-party credit. Extent, label, source and evidence are unchanged; `shard()` in verify.py emits the tag.
