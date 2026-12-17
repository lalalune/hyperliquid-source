# RE-011 #3918 • part-evm-01 • native Received amount filter

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Tested source is the
commit containing this packet, with file hashes in source.sha256.

Should a valid zero-valued Received log produce a native L1 effect?
The path is journal::Log → deposit_logs::decode_received → executor::extract_l1_effects.
The state adapter, checkpoint hashing and interpreter require no changes.
The seven existing path dependencies in src/evm/Cargo.toml remain locked.
The registered Alloy decoder (RE-011-node115-evm-identity-batch-7) already
accepts zero. The unregistered caller supplies the missing predicate.

## Observations

All addresses are ELF VAs. offline.log contains the instructions and bytes.
verify.py decodes the two .eh_frame records directly using the zR CIE,
checks complete linear decoding and checks every direct jump destination
against instruction boundaries within its FDE.

* In 0x42100c0..0x42106a0 the two emitter comparisons use 16 + 4 bytes
  of 0x22. On equality 0x4210124 calls 0x3897560 with output at rsp.
  At 0x38975f3 the decoder requires data length above 31. Its success
  stores at 0x38976b7..0x38976c3 place four byte-swapped limbs in
  output +8 through +39. Tag 12 at 0x38976c7 passes 0x421012d.
* Loads at 0x4210142/147 take those two halves. Stores to rsp+0x97
  and +0xa7 and reloads at 0x4210204/20c copy them to rsp and rsp+16.
  At 0x4210224 POR combines halves. PCMPEQD against zero followed by
  MOVMSKPS sets four bits for equal lanes. XOR with 15 sets ZF exactly
  when all lanes are zero. MOV preserves flags. JE at 0x421023b goes
  to 0x421033c, bypassing the configuration check and indirect call
  at 0x421025e. This rejoins the lookup path that can call Transfer
  at 0x42104be. Transfer requires three topics, incompatible with the
  two-topic Received success (see batch 7).

## Inference and limits

Suppress the native effect for zero at extraction time. Endianness cannot
alter this predicate. Nonzero amounts only pass this first gate. The Rust
effect carries the raw word before further processing. The configuration
guard and call through 0x64e7ec0 remain open for conversion analysis.
No final credit, full caller identity, new registerable byte window,
runtime execution of the capture or completion gate is claimed.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, Capstone 5.0.7 x86-64 Intel
syntax, pyelftools 0.32. Base make doctor and make verify passed.
With just the new test on base, both cases failed (before.log, exit 101).
With the executor fix all 111 crate tests passed (after.log).

Proof of change: zero with and without nonzero trailing data stays decodable
and produces no effect. Mixed batches include a short word, zero and each
of 256 single-bit amounts. An in-memory JE → JNE mutation retains valid
destinations and fails the instruction check independently of the ELF hash.

Runtime logs: before.log, after.log and offline.log are compact offline
outputs. Replay from repository root with the first Cargo command also
used for the pre-fix run.

```sh
p=research/work-items/RE-011-node115-part-evm-01-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/source.sha256"
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/evm/Cargo.toml --test received_gate
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/evm/Cargo.toml
python3 "$p/verify.py"
```
