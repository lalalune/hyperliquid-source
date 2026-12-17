# RE-010 · Block-end caller at 0x2c71250

Issue #3924, action-dispatch. Static Linux x86-64 node #115 only.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked VAs.

## Can one Rust body reproduce the complete block-end caller?

Yes, for the 3,157 bytes of FDE 0x2c71250..0x2c71ea5. The
[semantic packet](../RE-010-node115-router-callers/README.md) established
its paths and left caller byte identity open. [main.rs](main.rs) and
[types.rs](types.rs) compile to the same extent, instructions, stack slots
and exception ranges. With the
[stream caller](../RE-010-node115-stream-action-caller/README.md) and the
[wrapped caller](../RE-010-node115-wrapped-action-caller/README.md), all
three direct router callers now have byte-matched text.

## Observations

* Panic locations name `l1/src/exchange/end_block.rs` 194:32 and
  `l1/src/qtys/mod.rs` 835:1.
* The function collects sends, queued actions and per-user deltas, sums the
  sends of token 0 and passes the sum to 0x2c70160.
* A settlement error or an absent high mark sets the flag at +0x37da. That
  flag, new or old, sends the list and +0x3780 to 0x2317810.
* Each send becomes action tag 0xbf. Its sender is twenty 0x22 bytes for the
  token at +0x80, else 0x20 followed by the big-endian token.
* The byte at +0x37db selects 0x2c70fe0 over a direct router call. Queued
  actions always use 0x2c70fe0.
* The lazy cell at 0x64f01c0 holds a 24-byte value. Its state word is at
  +0x18. The function only forces it and does not read the value.

## Inferred, not established

Field, type and function names are ours. Error, success and action variants
are placeholders that only fix sizes, tags and out-of-line drop glue. The
source choices below were selected because the alternatives we tried
compiled to different code, not because the node shows them:

* The delta container is a newtype around a two-variant map. All 768 wrapped
  forms tried gave the exact instructions. All 384 unwrapped forms swapped
  two registers.
* The reply is matched inside this function. The error goes to a small
  helper in another codegen unit that owns it.
* 0x36aec00 takes the success value by reference here. Passing the whole
  result by value did not match in any form tried.

The last point disagrees with the stream caller packet, where only the
by-value form matched. The signature of 0x36aec00 is therefore unresolved,
and at least one of the two sources differs from the original there.

Other sources could give the same bytes. The original source structure is
unknown.

## Comparison

Two fresh rustc builds agree. Raw equality is 2,961/3,157 and all 2,949
bytes outside the 52 RELA fields are equal. Placing the 24 direct calls, 20
GOT operands and eight data operands reproduces all 3,157 bytes. The
verifier also checks eight relative GOT entries, the GLOB_DAT import of
`memcpy`, the CFI and all 164 LSDA bytes.

The data operands name three panic locations, one closure vtable and the
lazy cell. The vtable header, the cell layout and the `once.rs` 219:20
position equal the object's. The two local panic locations do not: ours name
`main.rs` positions. They are recorded, not matched.

Callees are unresolved declarations or local stand-ins and earn no credit.
Identity of the component remains open.

## Evidence

Change types: non-ui

Proof of change: [Unlinked object text](rebuilt.hex) and [input hashes,
relocations, placement and raw differences](records.json).

Test results: Five tests in `tests/test_action_dispatch_end_block_caller_115.py`
passed. They damage every target byte, each relocation attribute, repeated
callees, the CFI, the LSDA, the lazy cell and the extent.

Runtime logs: [Offline verification](offline.log). No captured binary was
executed. Reproduce from the repository root with Python 3.12, Capstone
5.0.7 and rustc 1.95.0.

~~~sh
p=research/work-items/RE-010-node115-end-block-caller
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_end_block_caller_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
