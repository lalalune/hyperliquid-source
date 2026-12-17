# RE-007 #3916 mark collection pricing, part-risk-46

Linux x86-64 node #115, a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Non-UI static reconstruction. Rust and probe MIT. Initial numerical replay on
8dbdad3d120aeb760a406147b5d79cc3cfe5836f plus this patch. The log includes
the Rust unit digest. No captured code ran.

## Observations

The verifier reads the actual .eh_frame records at 0x111a3e4 and 0xec2560,
decodes 165 and 274 instructions respectively and checks each jump destination
against instruction starts within its FDE. See offline.log for selected instructions.
At 0x24e5e57 the fold calls through 0x64e5f70, relocated to 0x44d9060.
It tests output +8 and selects the original oracle word on zero, otherwise
the double at +0. The 1188-byte callee ends at 0x44d9504 exclusive.

* 0x44d9071..90ca splits the asset by 10000. The quotient must match
  [r9+0x50] and the remainder must be below [r9+0x10]. A 32-byte row's
  byte +29 must be below seven. Failure branches to cold calls. Oracle
  conversion divides by table 0x7bb520 indexed by six minus this byte.
* Zero takes 0x44d9113 before the book calls. Both the direct and optional
  global-state paths clear rcx and store zero at +8 via 0x44d946c.
  Calls at 0x44d91ec and 0x44d9201 use book offsets +0xa8 and +0xc8.
  Both run before either zero check. Either zero gives the same absence marker.
* For scaled results A and B and scaled oracle R, a nonzero context byte
  +0x168 selects (max(A-R,0) - max(-(B-R),0)) / R at 0x44d92ac..92d4.
  Zero selects midpoint(A,B)/R - 1 at 0x44d92f7..93ac. All scaled
  u64 inputs are below the midpoint overflow threshold. The tree walk
  compares the full asset at 0x44d93e5. Equality reaches division by 100
  at 0x44d941a before the finite clamp to [-0.5,0.5]. The three output
  words are the resulting double and both original unsigned results.
  For decimal byte 6 and (oracle, first, second) = (100,200,250),
  membership yields 0.0125 or 0.01 respectively for zero or nonzero mode.
  Without membership both clamp to 0.5.

## Interpretation and limits

The output behaves as a fractional adjustment. Names, tree type, metadata
meaning and panic semantics are inferred. The new px/src/pricing.rs models
the two book calls as a lazy pair. Lookup of their shared argument, book
traversal, zero-oracle side effects, exact panic diagnostics and ABI identity
remain open. The old src/main.rs Rayon filter-map and px/src/lib.rs synthetic
quote are pinned by the original packet. A trial module declaration failed
its manifest check and was removed. The original suite's rebuild timed out
at 120 seconds. The new unit uses only std and is compiled directly and by
the px integration test. It is separate from the original harness, whose
Rayon 1.10.0, rayon-core 1.12.1 and tikv-jemallocator 0.6.0 dependencies
and five extent mismatches remain unchanged. No new matched bytes or gates.
Coordinator lead 0x44d9060 is a partial semantic candidate only.

## Replay from repository root

    p=research/work-items/RE-007-node115-part-risk-46-proof
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/verify.py" >work/r46-replay && diff -u "$p/offline.log" work/r46-replay
    cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-risk-mark-collect/px/Cargo.toml --target-dir work/r46target --test adjustment

The Python reference manually translates the observed paths using the ELF's
scalar and packed conversion biases, scale table, divisor and limits. It
checks fraction bits and both raw words or absence against optimized Rust
for 13 triples across seven scales, two modes and two membership outcomes.
It also inverts JE to JNE in a private copy and requires rejection without
using a hash failure. This is a static comparison, with no normalization,
runtime oracle or whole-function equivalence claim. Cargo checks the three
metadata failures before zero, lazy absence and clamp ordering.
