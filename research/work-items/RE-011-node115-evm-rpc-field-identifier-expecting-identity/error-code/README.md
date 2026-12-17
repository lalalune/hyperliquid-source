# RE-011 #3922 — JsonRpcError code and expected type

Linux x86-64 evm-rpc, node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision 615b5b823416233f9b46834c7a07cd0dacf9b1c1, replay at
acbe7dc84094a2d0c89edaee6e765231dcc289dc. Independent MIT Rust.
Link replay adapted from sibling linked-field-text. Existing Cargo.lock unchanged.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12, Capstone 5, GNU binutils 2.42 and rustc 1.95.0.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
p=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/error-code
python3 "$p/replay.py" >work/rnum
cmp work/rnum "$p/offline.log"
python3 "$p/link.py" >work/rlink
cmp work/rlink "$p/link.log"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: map-keys stopped at the code guard. Both the first sequence element at ELF VA 0x16fe9b7 and the map value at 0x16fec0f call 0x1705900..0x17059d4 (exclusive end). Its 0x47e33c relative table selects unsigned tags 1–4 then signed tags 5–8, with payload offsets equal to widths in bytes. The dword sign test and qword unsigned comparison reject values above i32::MAX. Tag 8 compares the sign-extended low dword against the original. Success writes zero and the dword at +4. Rejection writes one and a helper result at +8.

The range failures supply tag 1 or 2 and the original widened bits via GOT 0x64e0910 resolving to 0x5c54c30. Other types go to 0x1704de0. Both pass 0x640bec0 in rdx. Its +24 RELATIVE entry points at 0x16f0f90, which emits the three bytes i32 at 0x945183 through an indirect writer. This supports the signed type inference independently of the range comparisons.

Runtime logs: [offline.log](offline.log) records full conversion FDE disassembly, caller bytes, table, relocations and stream digests. [link.log](link.log) records both writer builds and raw comparisons. Only reconstructed probes ran.

Test results: Both logs reproduced, nine Cargo and three Python tests passed. At acbe7dc84 make verify reported a packet digest mismatch for src/node115-risk-candidate-scan/lib.rs and make catalogue-check reported stale README.md. Both files are outside this work.

## Implementation and comparison

error_code.rs returns a value or diagnostic inputs from a supplied 16-byte prefix. The static oracle uses target table destinations, load sizes, offsets and extension modes with manually translated guard predicates. Opt levels 0 and 3 each agreed on 131882/131882 cases including all tag bytes, exhaustive short integers and wide boundaries. Swapping byte interpretations produced 258 differences and lowering the unsigned limit by one produced one.

code_expected.rs uses the observed writer reference. rustc --edition=2021 --crate-type=lib -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Ccodegen-units=1 --emit=obj followed by GNU ld at the measured VAs gives 25/25 raw bytes twice, up from 21/25 before resolving PC32 at +14. Moving the constant by one byte fails, as do opcode and literal corruptions.

## Results and limitations

Controller candidate for a shared serialization dependency, allocated to evm-rpc pending attribution review, no overlap at acbe7dc84. Complete FDE [0x16f0f90,0x16f0fa9), linked.bin offset 0 length 25, target and source SHA-256 6f2c0be5baea7c31b0a18749a64f794ecc0f89d97550b2b86177088725646938, no masks. No first-party credit or gate requested. Placement is conditional. The conversion has semantic checks only. Dynamic writer targets, concrete diagnostics, ABI integration and caller cleanup remain open. Next recover message decoding at 0x16fe790.
