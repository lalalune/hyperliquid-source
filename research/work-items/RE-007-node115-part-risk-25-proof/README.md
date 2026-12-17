# RE-007 #3916 · part-risk-25 · spot release tracker

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `03277004f0a6849323ff9bb44abe6c78e3a66f72` plus the library
identified by SHA-256 in [offline.log](offline.log). New MIT source in
`src/node115-risk-spot-hold-release/src/lib.rs`. The unregistered lead
`[0x3c003c0,0x3c007fd)` is a semantic recovery only. No new byte credit.

## Replay from repository root

```sh
p=research/work-items/RE-007-node115-part-risk-25-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
CARGO_BUILD_JOBS=2 python3 research/work-items/RE-007-node115-risk-spot-hold-release/verify.py --rebuild
make doctor
make verify
```

The verifier reads five .eh_frame entries, disassembles their exact ranges,
checks internal branch destinations and prints selected static xrefs and
instructions. It runs the locked offline Cargo tests with two jobs and
compares their representation decisions with the two unsigned immediate
comparisons under the observed hit/miss branches. Changing the actual
0x3c004c2 operand in a private copy from 63 to 64 must disagree only on
the small 64-user miss. No capture execution or normalization.

## Observed

* Release adds 0x590 to the receiver, passes the user and token, calls
  0x3c003c0 at 0x3c0dbf9, then subtracts from balance +8. The callee saves
  rdx at [rsp]. NEG/SETO detects exactly bit 63 alone in the first word.
  Combined with unsigned length at +24 below 32, this takes 0x3dc5720
  and replaces four words with the third zeroed.
* Otherwise that sentinel selects 0x3c0058a. The other representation
  calls 0x45537a0 with a 20-byte key. Zero bypasses the length comparison.
  Nonzero and length above 63 call 0x3892850 and install the sentinel.
  The tree loop at 0x3c005e0 also compares 20 bytes. Both paths converge
  on 0x3f17ca0. Its indexed path returns a value at offset 24 of a
  48-byte row, calling 0x4548bb0 on the vacant arm.
* At 0x3c006f5 the saved token is compared unsigned with eight-byte keys.
  SETA/SBB gives 1 for greater (continue), 0 for equal (exit directly
  at 0x3c0075e), 255 for less (descend or insert). Empty root and leaf
  miss reach 0x370e120, whose empty path stores the key and increments
  the count. The equality exit skips this count update.

## Interpretation and limits

The library models a sorted deque/tree map of 20-byte users to ordered
sets of token IDs. It tests pre-lookup demotion below 32 and promotion
on a miss at 64, duplicate and extreme tokens, descending user insertion,
keys differing only in byte 20 and preservation across conversion.
The collection types and conversion semantics are inferred. The comparison
is static branch analysis plus compiled Rust tests, without full helper,
allocation, unwind, layout or compiler-output equivalence for this callee.

The existing packet hashes main.rs, ext/src/lib.rs and Cargo metadata.
The new library uses std and leaves that caller fixture intact. Its
Tracker::touch still black-boxes the arguments. Wiring in this library
requires refreshing that separate packet. The binary target uses pinned
indexmap 2.10.0, hashbrown 0.15.4 and equivalent 1.0.2 plus local ext.
The small balance path still takes the front unconditionally in place of
0x3ccabb0/0x3f16820. The ext product stub ignores token selection and scale
at 0x3c479c0 and report is a stub. The five pre-existing tests exercise
that fixture, including its overflow convention. Only the two library
tests exercise the new behavior. The 317-byte relocation-qualified
caller result is pre-existing. No registry or gate changes.
