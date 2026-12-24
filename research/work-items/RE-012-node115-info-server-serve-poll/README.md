RE-012 #3927: info server task poll of node/src/node.rs (0x2ae1360, 801 B)
==========================================================================

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: nothing from the node is
executed, no gate is requested.

Result
------

The poll function at 0x2ae1360 (801 bytes, owner node-runtime by own-location node/src/node.rs:236 in
RE-001-node115-function-owners) matches a Rust 1.95.0 rebuild at 16 codegen units: 693 of 693 bytes outside 27
relocation fields are equal (698 raw-equal bytes). The source is the harness of
RE-001-node115-info-server-bodies (axum 0.6.20, hyper 0.14.29, tokio 1.53.1) with one change in harness/src/lib.rs:

    pub fn serve(router: Router, addr: SocketAddr) -> impl std::future::Future<Output = ()> {
        async move { axum::Server::bind(&addr).serve(router.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() }
    }

Observed
--------

- #115 keeps the state byte at +0x278 and the drop flag of the router upvar at +0x279. It takes the address in
  place (lea rsi,[rbx+0xa0]) and copies only the 0xa0-byte router out of the future.
- The unchanged async fn of the source harness gives 877 bytes: it moves both parameters into locals first
  (state byte at +0x298, address copied from +0xa0 to +0xc0). An async move block has no such copy, and its build
  is 801 bytes with equal normalised instruction text (diff in offline.log).
- Panic locations: #115 has node/src/node.rs line 236 column 65 (the async block's resume-after-completion
  and resume-after-panic panics) and line 239 column 112 (the unwrap). The harness has src/lib.rs at other lines.
  The checker reports them as 0 of 3 equal; they are data, outside the compared code bytes.

Inferred and limits
-------------------

- The node most likely spawns this block from node/src/node.rs, where the router of 0x2aeaef0 (node.rs:208 and
  :225) is built. The expression spans lines 236 to 239 there; its exact formatting is unknown.
- Relocation fields are bound to #115 addresses by the checker's census of the rebuilt object, the method of
  RE-001-node115-unit-sweep.

Reproduce
---------

    python3 research/work-items/RE-012-node115-info-server-serve-poll/check.py --out $TMPDIR/sweep
    python3 tools/run_tests.py --only tests/test_residual_unit_sweep_115.py
