# RE-012 #3927 · ClientBlocks reply consumption on Linux x86-64 node #115

Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker nested-node-runtime-002. All addresses are ELF VAs with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: The [reader construction](../RE-005-node115-state-construction/README.md)
and [limit writers](../RE-005-node115-limit-writers/README.md) establish the input
side. The [bootstrap handoff](../RE-017-node115-bootstrap-response-row-handoff/README.md)
takes the returned vector onward. This packet resolves where the prefix length
goes between those boundaries, including the two different return widths and
the unsigned subtraction guard on each of three decoder continuations.

Test results: Run the following from the checkout root on Linux AMD64
with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7 and Rust 1.95.0.
Tested base 9bb25687dd3dbc774a2d3ac010f348e82793d54c plus this packet.

```sh
p=research/work-items/RE-012-node115-nested-node-runtime-002-proof
make doctor >work/002doctor 2>&1
make verify >work/002verify 2>&1
bash "$p/replay.sh" >work/002replay
cmp "$p/offline.log" work/002replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records the six FDEs, body hashes,
selected instructions, mutations and probe results from [replay.sh](replay.sh).
Only the independently built Rust probe ran. No captured executable or network.

## Observations

* The runtime manifest names `../node115-client-block-success` directly.
  `src/node-runtime/wire/client/Cargo.toml` builds the same lib.rs with the
  u64 reader state, u32 varint, signed scalar and daycount date crates.
  It serves as the isolated build here. In production `gossip_rpc/query.rs`
  passes the frame and request limit to `gossip_rpc.rs::decode_block_reply`.
  After two zero tags this adapter passes the remaining slice, limit and
  accumulated charge to `wire::decode_payload_prefix_metered` and takes
  only `.result`.
* The query at 0x5a6b8b5 calls 0x58606f0 with output at rsp+0x2a0.
  Its call at 0x5860742 supplies a separate output at wrapper rsp+0x68
  to 0x4e465a0. Each of 0x4e46683, 0x4e4675e and 0x4e46909 calls
  0x5aac7c0 with reader rsp+0x58 and output rsp+0x80 in the inner frame.
  The zero/zero path binds 0x5ab7f10 to 0x5824f20 via RDX (call R14
  at 0x5825046). The callback calls 0x4fbad90. Vector success writes
  qwords 3 and 0 followed by the vector triple at +0x10 through +0x20.
* On the tag != 5 paths, 0x4e466e6, 0x4e467e4 and 0x4e46998 subtract
  remaining length [rsp+0x70] from original length R14/R15. Borrow
  branches to separate call sites followed by UD2 if they return.
  Otherwise the inner output gets the first 48 bytes of response storage,
  a qword 1 at +0x30 and the difference at +0x38. This is distinct
  from the charge slot at rsp+0x78. Padding or inactive lanes within
  response storage have no assigned meaning.
* The wrapper takes three 16-byte loads at rsp+0x68/+0x78/+0x88.
  Neither metadata qword at +0x98/+0xa0 is read by direct stack
  operands on the three checked normal routes, including the diagnostic
  detour. The stores at 0x58607ba..0x58607c5 forward only 48 bytes.
  The query tests tag 5 at 0x5a6b8c2.

## Interpretation and bounds

This explains the adapter's prefix behavior. The guarded difference can
be smaller than input length. The caller loses that difference before
the query receives the result. A suffix alone need not invalidate a decoded
success here. This does not establish transport acceptance or other callers.
The [probe](probe.rs) uses the [grammar](../RE-001-node115-client-block-success-grammar/README.md)
with two precharged tags (8), zero or one all-zero row, and a three-byte
suffix. Prefixes of 3 and 76 bytes charge 16 and 214 respectively.
Both truncations and both one-unit budget reductions fail. The verifier
also re-decodes changed instruction bytes in memory after digest validation,
substituting the charge slot and shifting a response load into metadata.
Both fail operand checks.

The verifier reads signed PC-relative FDE starts and lengths directly
from .eh_frame, decodes complete bodies, and walks selected direct edges.
It assumes ordinary returning calls and preserved registers. It does not
model aliasing through helpers, unwind behavior, every TLS state, or prove
Rust ABI or byte identity. No masks or coverage credit. Coordinator lead
0x58606f0..0x586082d (317 bytes) is a wrapper for future reconstruction
and comparison, including timing and cleanup. Existing registrations for
0x4e465a0, 0x5aac7c0 and 0x5824f20 remain unchanged.
