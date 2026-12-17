# RE-012 · Gossip RPC reply ownership on unwind

Issue #3927, node-runtime. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All target addresses are linked VAs in `artifacts/node/115/hl-node`.
The base for the comparison is `9ec5f780ec`.

## Evidence

Change types: non-ui

Proof of change: The [bootstrap study](../RE-012-node115-gossip-nv-bootstrap/)
identifies the gossip request at `0x5a6a640`. Its landing pad calls
`0x5a3b760` at `0x5a6bed6`. That function compares the tag against
decimal 68. Other values tail-branch directly to the existing node
error release at `0x5a4b050`. On equality, the pointer advances eight
bytes and the reply at that offset is dropped by `0x5a4fa00`.

| Newly compared FDE | Bytes | Raw equal | Equal outside fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x5a3b760..0x5a3b772 | 18 | 10 | 10/10 | 2 |
| 0x5a4fa00..0x5a4fb20 | 288 | 273 | 268/268 | 5 |

The first word of the reply has three cases relevant to cleanup.

* Word 3 and a zero byte at +8 select the client block vector at +16.
  The vector destructor at `0x5b4c550` releases pairs of Arc owners.
  Both normal and exceptional exits free nonempty storage with a
  capacity multiplier of 16. The LSDA covers [127,135) and transfers
  control to +253 on exception. A nonzero byte at +8 skips the release.
* Word 4 selects peers. The minimum signed word at +8 selects the tree.
  It is consumed through `0x51e8720` until the returned node is null.
  A nonzero ring capacity instead gives a byte count of 24 times capacity.
* The remaining valid status representations need no release. The
  outer niche tags are in-memory values, distinct from the wire tags.

[verify.py](verify.py) extracts the two [linked Rust symbols](bodies.bin)
and checks all seven fields in both ELFs. The PLT32 conditional branch and
tail jump refer to the compiled .text section with addends. Both named
PLT32 calls resolve directly to the vector and map helpers. The two
GOTPCREL references resolve via RELATIVE entries to _rjem_sdallocx.
The resume call uses a PLT stub bound to the _Unwind_Resume jump slot.

The [raw results](records.json) include three existing callees as
uncredited witnesses. The error release (213 bytes), vector release
(180 bytes) and tree iterator (938 bytes) each match outside their
fields. Their operand checks include all 20 error jump-table offsets,
both navigate.rs locations (600,48 and 198,39) and the two distinct
Arc slow paths. This also distinguishes the iterator from an unrelated
938-byte specialization linked into the same Rust binary.

Test results: Run at repository root on x86-64 Linux, Python 3.12,
pyelftools 0.33, rustc 1.95.0 and local Cargo paths.

```sh
p=research/work-items/RE-012-node115-runtime-high-rpc-reply
python3 "$p/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/rpc-test" cargo +1.95.0 test --offline --locked --manifest-path "$p/model/Cargo.toml"
python3 -m unittest tests.test_node_runtime_high_rpc_reply_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records two clean builds,
612 bit flips across both sides, seven wrong relocation kinds and
the layout test. The Python tests additionally swap destinations
inside otherwise matching windows. Neither captured binary ran.

## Inferences and limits

[The Rust model](model/src/lib.rs) uses the MIT
[error layout](../RE-012-node115-gossip-error-ownership/error.rs),
the [consensus ownership model](../RE-008-node115-consensus-identity-batch-15/source/messages.rs),
and response shapes from [the decoder](../../../src/bincode-fork/src/de.rs)
and [transport](../../../src/net-utils/src/gossip.rs).
Names and unowned fields are inferred. The additional owners in
[main.rs](model/src/main.rs) retain out-of-line glue. With 16 codegen
units the iterator had 958 bytes in the probe. Three reproduced all
five compared bodies together. This does not establish the original
unit count. At the next level the compiled row Arc slow path has 150
bytes against 155 in #115. It is uncredited. The request future itself
and whole-component data and unwind identity remain open.
