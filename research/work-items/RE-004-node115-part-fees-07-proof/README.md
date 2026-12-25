# RE-004 #3913 · Fee schedule extra-row iterator · part-fees-07

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested changes on base f9da05f51bbdb6ffc24375b003743eac78660f8a.
Static offline analysis only. See offline.log for compiler versions, actual
object bytes, relocations, disassembly, linked bytes and controls.

## Result for integration

Upgrade candidate for existing foundation row
`node115-fp-foundation-l1map-iter-4504fe0`, ELF VA [0x4504fe0,0x4505026).
The wave1 L1Map comparison left 66/70 equal. Here GNU ld resolves the
sole PLT32 (+5, addend -4) to obtain 70/70 equal with no masks and no
additional window. No registration, gate, or helper credit.

## Placement evidence

* The verifier checks the target hash and reads actual .eh_frame records
  against the indexed CIE, PC-relative start and extent. It decodes both
  complete consumer FDEs. In 0x36a1c20 the call at 0x36a2651 reaches
  0x3d3b6c0. Separately the loop call at 0x36a2ab6 supplies the wrapper
  start. A null RAX exits, otherwise addsd consumes [RDX] and loops.
* The disjoint finiteness scan (registered fees-schedule-scan) branches
  on tag 2. Its flat path advances by 32 and forms RDX at row+24.
  The tree call at 0x3d3bac3 supplies the peer address. Both paths join
  at the load through RDX. This shared row contract motivates binding
  the emitted BTreeMap iterator symbol to that peer. The scanner's own
  four relocation bytes remain outside this comparison.
* Both 0x37c7260 and 0x37c4430 agree in full with their separate wave20
  linked records (532 bytes each, same source symbol). The symbol alone
  cannot select the correct copy. The verifier links the wrapper object
  at the caller-derived address with each external definition before
  reading the wrapper body for comparison. The alternative misses bytes
  5–7. Mutating the successful value displacement from 24 to 16 also
  fails, at byte 61. No target operand is inserted into the object.
* The object's .eh_frame PC32 references the wrapper section. The CIE
  matches exactly. The object and target FDEs refer to their respective
  CIEs and cover 70 bytes with empty augmentation and no CFI changes.
  The object has four extra trailing DW_CFA_nop bytes. No raw unwind
  identity or global linker layout claim.

## Scope and tests

In src/node115-fee-schedule-compose, src/extra.rs is an independent
Rust iterator using alloc only. tests/extra_order.rs imports it by path
and feeds its output to the existing library's evaluate. This preserves
the older composition manifest and public API. The library still accepts
a slice and requires a floor callback. The test checks exhaustion and
the inclusive ceiling with a wrapped ring [1, 2^-53, 2^-53] versus
the tree order [2^-53, 2^-53, 1]. Under ties-to-even the first reaches
1 and two callbacks, the second reaches 1 + 2^-52 and zero callbacks.

The key representation, ordering and container types are modeling choices.
No native construction, ABI, diagnostic or complete validator equivalence
is inferred. The separately emitted local tree body is 500 bytes, unlike
the 532-byte peer. Its bytes and four relocations are retained as a
negative result. Only the wrapper is linked here against the established
external helper. See RE-001-node115-fee-map-iteration for traversal,
RE-004-fees-schedule-scan for the scan comparison and
RE-002-node115-wave20-mono-link for the linked peer inputs.

Run from the repository root with the #115 FDE index present.

```sh
p=research/work-items/RE-004-node115-part-fees-07-proof
s=src/node115-fee-schedule-compose
python3 -O -B "$p/verify.py" >work/fees07-replay.log
cmp "$p/offline.log" work/fees07-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$s/tests/extra_order.rs"
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml" --release
```

Replay was identical. Both profiles passed 10 tests each. Formatting
and make doctor passed. make verify stopped on the unchanged
src/node115-agent-erase-state/nonce.rs (manifest 8bfe6ad9, actual
fcc580f1). make catalogue-check was terminated at the 100-second
shell limit. Full suite and catalogue verification remain with integration.
