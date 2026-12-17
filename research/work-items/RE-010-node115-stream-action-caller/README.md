# RE-010 · Stream action caller at 0x27048a0

Issue #3924, action-dispatch. Static Linux x86-64 node #115 only.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked VAs.

## Can one Rust body reproduce the complete stream caller?

Yes, for the 1,455 bytes of FDE 0x27048a0..0x2704e4f. The
[semantic packet](../RE-010-node115-router-callers/README.md) established
its paths and left caller byte identity open. [main.rs](main.rs) and
[types.rs](types.rs) compile to the same extent, instructions and stack
slots. With the [wrapped caller](../RE-010-node115-wrapped-action-caller/README.md)
this closes two of the three direct router callers. 0x2c71250 remains
unmatched.

## Observations

* The function takes an iterator (position +8, end +0x18) and a closure of
  four words: output length pointer, length, output base and exchange. It
  matches `IntoIter::fold` as used by extending a vector from a mapped one.
* Rows are 0x148 bytes and outputs 0x168 bytes. The row tail 0x126..0x148 is
  saved as one 34-byte block, so its last two bytes are padding that was
  copied with the row.
* Only a deadline strictly below the clamped block milliseconds skips the
  router. That path charges the usage map and yields error 0xd0.
* The hash 0x2b6e540 calls an out-of-line 0x2b41610. The key is copied
  before that call, although the hash reads the original.
* The converter slot overlaps the lookup closure on the stack, so the
  converted reply is not live during the charge.
* No store of result tag 15 exists on the expired path.

## Inferred, not established

Field, type and function names are ours. The error, success and action
variants are placeholders that only fix sizes, tags and out-of-line drop
glue. Four source choices were selected because alternatives compiled to
different code, not because the node shows them:

* The router wrapper is not `#[inline]` and takes the context by value.
  ThinLTO then imports it, which keeps the padded row tail whole.
* The map uses the standard `RandomState`. A model hasher whose effects LLVM
  can see moves the key copy after the hash call.
* The reply is built as an operand of its aggregate. Binding it first makes
  it live across the charge and adds 0x20 bytes of frame.
* The success converter 0x36aec00 takes the whole result by value. Lending
  it a reference leaves the extra tag store. That converter does drop the
  nested error itself, but its signature is not recovered. Its jump table
  has no arm for tag 15.

Other sources could give the same bytes. The original source structure is
unknown.

## Comparison

Two fresh rustc builds agree. Raw equality is 1,387/1,455 and all 1,379
bytes outside the 19 RELA fields are equal. Every field has width four and
addend -4. Placing the 12 PLT32 calls and seven GOT operands reproduces all
1,455 bytes. The verifier also checks three relative GOT entries, the
GLOB_DAT import of `memcpy`, the CFI and all 64 LSDA bytes. No compiler flag
beyond the component's usual set is needed. indexmap 2.10.0 follows the
[release evidence](../RE-002-node115-indexmap-version-link/README.md).

Callees are unresolved declarations or local stand-ins and earn no credit.
Identity of the component remains open.

## Evidence

Change types: non-ui

Proof of change: [Unlinked object text](rebuilt.hex) and [input hashes,
relocations, placement and raw differences](records.json).

Test results: Five tests in `tests/test_action_dispatch_stream_caller_115.py`
passed. They damage every target byte, each relocation attribute, a repeated
callee, the CFI, the LSDA and the extent.

Runtime logs: [Offline verification](offline.log). No captured binary was
executed. Reproduce from the repository root with Python 3.12, Capstone
5.0.7 and rustc 1.95.0.

~~~sh
p=research/work-items/RE-010-node115-stream-action-caller
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_stream_caller_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
