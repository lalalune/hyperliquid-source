# Ethereum RPC JSON writers (45 functions)

Issue 3924, worker action-dispatch-p01. Target: Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Question: what are the functions from 0x250e2a0 to 0x250f1d7, and what else shares their JSON writer?

Observation: they are serde's `FlatMapSerializeStruct::serialize_field` with serde_json's entry
writer folded in, over jsonrpsee's bounded reply buffer. Their callers pass the field names of the
alloy block header, EIP-7702 transaction, blob sidecar and signature types. This is upstream code,
registered with the `vendored-crates` dependency tag and no first-party credit.

Result: `crate/` builds the unmodified published crates (versions in `crate/Cargo.lock`) and serializes
Ethereum RPC replies through jsonrpsee. 45 complete functions (14,643 B) equal the node outside the linker
relocation fields. Every call target, string, table and panic location compares equal by content
(`offline.log`). 15 functions also load one pointer to a CPU feature cache in zero-filled memory. That
pointer has no content to compare and is listed as unproven.

Version evidence: the node's panic locations name `z_vendor/<crate>/src/<file>` with a line and column.
They equal serde_json 1.0.154, ruint 1.21.1 and const-hex 1.14.1 as locked here.

Inference: the crate is compiled with 11 codegen units. That count puts serde's flatten writer and
serde_json's entry writer in one unit and the alloy types in others, as the node's layout implies. It
is a property of this small crate, not a claim about the node's own setting.

Not established: 5 further functions of equal code were not registered because a callee is not proven
(0x2546170, 0x255bc60, 0x25777e0, 0x25b8400, 0x25bd2a0). The reply wrappers (0x22d02d0 and its 13
siblings, 0x260a260 onwards) do not match yet. Functions with equal bodies can differ in the field type.

Reproduce from the repository root:

    python3 research/work-items/RE-011-i3924-eth-rpc-json-writers/verify.py --build
    HL_REBUILD=1 python3 -m unittest tests.test_i3924_eth_rpc_json_115

Cargo.lock pins serde 1.0.229, which is yanked on crates.io, as the earlier serde packets do.
