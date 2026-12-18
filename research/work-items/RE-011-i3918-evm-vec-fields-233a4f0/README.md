# RE-011 · #3918 · Vec transaction fields for blob fees and access lists

EVM Slice B, bx_kg44v4m7_agent-2. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d9ce98341`. This packet and fp-evm.json add two previously uncovered
Rust comparisons from the [Vec writer trace](../evm-block-header-vec-serializer-115/).
The verifier uses the transaction packets' build and object readers.

## Observations

Both complete .eh_frame FDEs use the serializer's first three words as
capacity, pointer and length. Only byte +27 equal to 1 enables the field
name. There are two separate capacity tests for the marker and the text.
Both slow paths call 0x231e050, passing element size and alignment of 1.

* ELF VA 0x233a4f0..0x233a5a2, called at 0x23336cc. Stores 0xb0 and
  copies 16 bytes from 0x455de0 (`maxFeePerBlobGas`) using movups.
  The tail jump at 0x233a542 passes the value to 0x2967e20.
* ELF VA 0x233b630..0x233b6fc, called at 0x2332935, 0x2332d09, 0x233369f
  and 0x2333a95. Stores 0xaa and the immediate bytes of `accessList`.
  The tail jump at 0x233b693 passes the distinct newtype name `AccessList`
  at 0x5ea935 to 0x2275200.

## Interpretation and limits

A byte-only build specialized the reserve function and omitted two layout
arguments, giving 156 and 182 bytes. Exercising Vec reserve with a second
element layout in main preserved the general calling convention and yielded
178 and 204 bytes. The harness models the nested values as u128 and three
opaque words. Its recording leaves test forwarding and error propagation.
Their implementations, original types, allocator, unwind metadata and
full wire behavior remain open. Next compare the EIP-4844 caller at 0x2333450.
No component gate changes.

## Evidence

Change types: non-ui

Proof of change: 351/382 raw equal bytes, zero raw-equal functions.
All 350 non-relocation bytes match. Eight four-byte PC32/PLT32 operands
resolve bijectively to three code destinations and two verified literals.
No jump tables occur. records.json retains callers, masks and raw differences.
bodies.bin concatenates both unchanged compiler STT_FUNC sections.

Test results: Two tests cover four flag values, five capacity boundaries
and both leaf outcomes, including preservation of a prefix. A flag change
fails byte comparison. Equal-length mutations of the fee key and newtype
name both fail literal comparison. Independent builds agree.

Runtime logs: [offline.log](offline.log) records versions, commands and
controls. Run here with pyelftools 0.33. The compiler driver uses rustc
1.95.0, edition 2021, -O, one codegen unit, binary crate and object emission.
No captured code executes.

```sh
CARGO_TARGET_DIR=../../../work/b3918/cargo cargo +1.95.0 test --offline --locked
python3 -B verify.py --rebuild
sha256sum -c MANIFEST.sha256
```
