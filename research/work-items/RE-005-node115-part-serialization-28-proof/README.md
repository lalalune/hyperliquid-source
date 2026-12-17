# RE-005 #3907 · part-serialization-28 · #115 list framing

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed on 18f4691b7180dcc962889c0f3e962ed9080127b3. The submitted commit
identifies the tested patch. MIT, independently authored. Linked ELF VAs.

## Question

Does the enclosing decoder bound the flag pair by slicing to the advertised
payload size? The earlier RE-005-node115-rlp-flag-pair packet treated caller A
as context. Its lib.rs models the scalar and pair, and tests/predictions.rs
checks frozen vectors. Neither exposes enclosing list errors. This change adds
list.rs and tests/list.rs in src/node115-rlp-flag-pair.
Cargo.lock contains only this no_std crate. No third-party Rust dependencies.
The original packet pins lib.rs and both Cargo files. An initial in-place
edit failed make verify (Packet file digest mismatch for lib.rs) and was
withdrawn. The integration test imports list.rs by path. The module uses the
original Reader and is not re-exported from the pinned library.

## Observations

* In caller A, 0x2986cae loads remaining length into r12. Direct bytes go to
  code 6 without cursor writes. Short strings advance the header and check
  availability and the 0x81 canonical form before code 6. Short lists at
  0x2986dbf advance one byte and compare r12 with the wrapped prefix plus
  0x40 in bpl (then movzx into ebx). Long forms check width before consuming
  length bytes, reject a zero first byte, bswap the length, require at least
  56 and enough payload, then distinguish string from list at 0x29870bd.
* At 0x2986de7 the caller saves the cursor pointer, calls through slot
  0x64df8a0 and tests a sentinel at 0x2986e09. On success it reloads the
  pointer at 0x2986ef8 without any intervening store of declared length to
  that cursor. The call at 0x2986efd reaches 0x298f160, which calls
  0x2a00700 twice. Pair tag 2 takes 0x29870e0 before the size check.
* On pair success, rdx is remaining length. At 0x2986f6b..0x2986f7c the
  caller compares remaining + declared (rbx) with initial post-header r12.
  Inequality reaches 0x29870cf. Subtraction, register moves and stores at
  0x2987099..0x29870a0 give three qwords (8, declared, initial - remaining).

## Interpretation and limits

The Rust model passes the full tail to an earlier-fields callback and then
the pair. It keeps consumed bytes on failure and compares counts only after
both succeed. A declared size smaller than consumption can therefore produce
code 8 even when the pair crosses the declared boundary. Synthetic tests use
one word for the callback. They predict the framing given that callback's
cursor and result. The indirect decoder's schema, native ABI, cleanup,
unwind paths and indirect helper identities remain open. For valid x86-64
Rust slices neither the checked sum nor subtraction can overflow with a
monotone cursor. Native arithmetic trap paths are outside this model.

No node execution, normalization, compiler identity or gate claim. The
catalogue already lists 0x2986c90 and 0x2a00700 under foundation. The
unregistered 706-byte 0x298f160 root remains a lead for compiler comparison.
No new registerable byte window. This concerns RLP, with no inferred bincode
schema. The seed catalogue has no inferred addresses.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, Python 3.12.3, pyelftools, Capstone 5.0.7,
  rustc 1.95.0. Run from the repository root with the authenticated artifact.
- Proof of change: verify.py checks CIE encoding and FDE extents directly,
  disassembles each full range, checks local branch destinations and selected
  instruction operands, then reverses the mismatch branch in a private copy.
  The Rust tests exercise all 56 short declarations against four consumed
  bytes, malformed headers, a 56-byte list/string contrast and corrupt fields
  before and across the boundary. Comparison is against static predictions.
- Runtime logs: offline.log records the commands and output. No captured code ran.

```sh
p=research/work-items/RE-005-node115-part-serialization-28-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
