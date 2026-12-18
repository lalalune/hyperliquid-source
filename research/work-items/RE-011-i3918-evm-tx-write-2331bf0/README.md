# RE-011 · #3918 · Transaction body dispatch to the MessagePack writer

EVM Slice B, bx_kg44v4m7_agent-2. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a3b36188d87ce1d2586de20425b261b58850664f`. The question was whether
the family A field traces in [evm-tx-rmp-struct-serializers-115](../evm-tx-rmp-struct-serializers-115/)
suffice to rebuild the five unregistered transaction body dispatchers in Rust.
This packet supplies the source and comparisons for fp-evm.json.

## Observations

The caller FDE at ELF VA `0x2336a80..0x2336d51` loads each variant string
and calls the corresponding body. The verifier checks the key LEA, length,
literal, direct call and each callee's complete .eh_frame range.

| Variant | Call VA | FDE [start,end) | Bytes | Raw equal | rel32 fields |
|---|---|---|---:|---:|---:|
| Legacy | 0x2336bc4 | 0x2331bf0..0x2331e5f | 623 | 555 | 21 |
| Eip1559 | 0x2336c6c | 0x2332430..0x23326e3 | 691 | 619 | 23 |
| Eip2930 | 0x2336d01 | 0x2332eb0..0x2333143 | 659 | 589 | 22 |
| Eip4844 | 0x2336cb8 | 0x2333150..0x2333444 | 756 | 680 | 25 |
| Eip7702 | 0x2336c18 | 0x2333c30..0x2333f02 | 722 | 648 | 24 |

Five relocation-qualified matches, 3,091/3,451 raw equal bytes, zero
raw-equal functions. All 2,991 bytes outside the 115 four-byte PC32 key
and PLT32 call operands agree. The unmodified STT_FUNC sections are concatenated
in bodies.bin. records.json retains offsets, raw differences, symbols, literal
bytes and all 24 bindings across the five functions. Each symbol resolves to
one distinct destination. All 15 helper roles agree with roles.tsv, and the
nine distinct object key sections equal the addressed node bytes. No jump
table references occur in the five bodies. No placement or linking is used.

## Interpretation and limits

At 0x2331c0e the legacy count uses a compare with 1 and subtract-with-borrow
from 7. At 0x2331c6a it checks the first word again before emitting chainId.
A plain Option<u64> model compiled to 591 bytes and reused a cached tag.
The raw tag in a Cell models the observed reload and nonzero test. This
does not identify the original type or imply that malformed tags are valid.
The other bodies declare 8 to 11 fields. The quantity helper copies each u64
after writing the optional key. The writer flag at +11 is modeled as a Rust
bool for canonical inputs only.

The trace sink models out-of-line calls and injected write failures. Opaque
fields model only the accessed offsets. Tests check field order, named and
compact headers, legacy presence and the first error at every event against
the prior tables. They do not execute the node or establish full wire output.
Helper implementations, real nested layouts, error payloads, exception
metadata and integrated identity remain open. Next compare the out-of-line
recipient and blob-fee writers reached from these dispatchers. No gate change.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) records the five Rust tests and a
second independent object build checked against the first. Two source
variants change the count and a same-size key. Both are rejected.

Proof of change: The five previously uncovered bodies now have equal-length Rust object sections with zero differences outside relocation fields.

Runtime logs: [offline.log](offline.log) includes the exact offline commands and controls.

From the packet directory on Linux x86-64 with rustc 1.95.0 and pyelftools 0.33,
run the following commands. The verifier uses rustc directly with edition
2021, binary crate, object emission, -O and one codegen unit.

```sh
CARGO_TARGET_DIR=../../../work/b3918/cargo cargo +1.95.0 test --offline --locked
python3 -B verify.py --rebuild
sha256sum -c MANIFEST.sha256
```
