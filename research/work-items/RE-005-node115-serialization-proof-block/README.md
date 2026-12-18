# RE-005 #3929 · BlockWire and CommitProof at 0x282daa0 and 0x2831880

Serialization, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9363ea6f09. Static comparison of two complete ELF VA intervals.
No acceptance change.

## Observed calls and branches

The [specialized client](../RE-005-node115-serialization-client-specialization/)
calls 0x282daa0 at 0x27073ff. This function reads the signature at 0x282dacc
and the header at 0x282db3f. Their targets are 0x2cd7830 and 0x2cdc130.
The first rejects tag 1, the second rejects the minimum signed 64-bit word.
The signed value is saved at rsp+0x288. Its header precedes its signature
in memory even though the signature is decoded first.

The optional proof charges one byte in mode 1. At 0x282dc88 and 0x282dc9d,
overflow or an exhausted budget takes error 2. Empty input branches at
0x282dcb6 to error 0 with one missing byte. After consumption, tag 0 takes
the absent path at 0x282dd47. Tag 1 calls 0x2831880 at 0x282dce8.
All other tags enter 0x282dd4c with error 5. The 64 bytes at 0x5eb1b5
spell `core::option::Option<node::consensus::client_block::CommitProof>`.
Both references to 0x451270 select the 0..=1 descriptor. The verifier
compares both constants with their defining Rust object sections.

At 0x28318ac and 0x283192b the proof repeats the signature and header
reads. The call at 0x2831a61 reads 104 bytes of quorum state via 0x2e3c2e0.
The error sentinel here is 0x8000000000000001. The successful output
holds 376 signed bytes then the quorum. At 0x282de4e the block stores
the proof niche word at +0x178. A failed final read in either function
releases the vector of 32-byte hashes then calls 0x2780350. A panic
instead drops the signed value via 0x2783d20 and resumes unwinding.
[records.json](records.json) includes full disassembly with original bytes,
FDE and CIE addresses, helper hashes, operands and mismatch positions.

## Rust comparison

[block.rs](block.rs) adapts the MIT Wave 6 layout and signed-bundle model.
The address roots retain all three entry points. The generic signed decoder
uses inline(always). These are code generation probes. With the ordinary
generic decoder the lengths are 743 and 1,015 bytes, and with 16 consumer
codegen units the block is 999 bytes. The selected four-unit build gives
the following results in two identical builds.

| ELF VA range, exclusive end | Raw equal | Outside relocation fields | Fields |
| --- | ---: | ---: | ---: |
| 0x2831880..0x2831b68 | 708/744 | 704/704 | 10 |
| 0x282daa0..0x282de88 | 948/1,000 | 944/944 | 14 |

[bodies.bin](bodies.bin) concatenates the original unlinked sections.
Only four-byte PC32, PLT32 and GOTPCREL object fields with addend -4
are excluded. Each must be zero in the object, end at the corresponding
instruction boundary and resolve to the checked destination in #115.
The verifier checks the allocator, memcpy and panic slots and unwind PLT.
No vtable access was observed. Both matches are unique across same-length
FDEs. Neither is a repeat of the upper Wave 6 pair. The unwind header,
CIE including personality binding, 126 linked CFA bytes and both
37-byte exception tables at 0x23e314 and 0x23e22c agree. The common
parser counts 36 bytes each. Replay separately includes the empty
exception specification at the type table base and excludes alignment.

The same build also matches 0x2cd7830 (287/291 raw, 283/283 outside two
calls to 0x2cd7d90) and 0x2783d20 (36/44 raw, 36/36 outside the free
and parent drop operands). No helper credit. The header and quorum
reader declarations model only the calling convention. Their six-byte
adapters cannot replace the 1,697 and 985 byte implementations. Map
payloads are layout assumptions. Parent drop remains 269 versus 443 bytes.
The full graph, original generics, linked placement and runtime behavior
remain open. Next compare the timestamp and parent unwind paths of 0x2cdc130.

## Reproduction

From repository root, Linux x86-64, Python 3.12, Capstone 5.0.7,
rustc 1.95.0, edition 2021 (allocator shim 2024), optimization 3,
overflow checks, v0 symbols and ThinLTO. The replay imports the fork,
ELF and unwind readers through the signed-bundle packet. No link or
execution of the probes or captured programs. [offline.log](offline.log)
includes one corruption per text byte, both truncations, CIE, CFA,
LSDA and final specification mutations, and both build controls.

```sh
p=research/work-items/RE-005-node115-serialization-proof-block
python3 -B "$p/rebuild.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_proof_block_115
```

Use `--write --controls` to regenerate, then `--register` and `make catalogue`.
