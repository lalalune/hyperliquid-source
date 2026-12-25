# RE-001 #3914 · MultiSigVecData read from a byte string: 0x2fb79c0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Question: why did the sequence form of the `MultiSigVecData` reader
come out at 1,113 B in RE-008-alt-state-type-decoders, against 1,149 B in the node?

## Result

| FDE | Bytes | Raw equal | Outside 25 fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x2fb79c0,0x2fb7e3d) | 1,149 | 1,051 | 1,049/1,049 | matched |

This is serde's derived `visit_seq` for `SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error>`.
It runs when the record arrives as a message-pack byte string. Its only caller, 0x31fe860, is the
record's own reader, already matched in RE-008-alt-state-type-decoders. The owners table had
this function as `MultiSigVecData (split)`, type unsettled; its caller and body settle it.

[harness](harness/) is Rust, rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 32 codegen
units, crates.io dependencies vendored in this repository. [check.py](check.py) compares the
complete FDE. It requires that each compiled name leads to one #115 address and each address to
one name, and that changing one unmasked byte fails. [offline.log](offline.log) has two builds.

Every callee compiled here also equals the function its call reaches, outside fields:
0x3b6b000, 0x2f7fe90, 0x421a320, 0x4525390, 0x422f9b0, 0x3ee9ac0. They are registered elsewhere and not credited.

## Observations

* Record layout, 0x78 bytes: signatures 0, bytes 0x18, chain id 0x30, user 0x50, outer signer
  0x64. The elements are read in the order chain id, user, signatures, outer signer, bytes.
* 0x2fb79dc calls `next_element` 0x3b6b000 for the 256-bit chain id. The other four elements
  are read inline. The `Signature` reader 0x2f8ddd0 calls the same function twice.
* The iterator is read again from memory after every call.

## What was wrong before

* The earlier harness has its own 256-bit type. The node's 0x3b6b000 is `primitive_types::U256`
  read by impl-serde, as RE-001-node115-foundation-signature-visit-seq found for `Signature`.
  With the local type the first element is read inline.
* With few codegen units the compiler sees 0x3b6b000 together with its caller, proves that it keeps no
  pointer, and holds the iterator in registers: 1,107 B with 8 units. With 32, 64 and 128 units the
  body is the node's. In the node the crate is much larger, so the two are apart anyway.

## Limits

Field names come from the serde names in the binary. `User`, `Address` and `UnvalidatedVec` are
newtypes named in the binary; more wrappers would give the same code. The panic location
0x6473f88 has the same line and column but another source path. Unwind data is not compared.

## Replay

From the repository root, with fresh directories. Static comparison only; no built program or
node is run. Needs pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-multisig-vec-bytes-2fb79c0/check.py
python3 -B research/work-items/RE-001-multisig-vec-bytes-2fb79c0/check.py --rebuild work/msv
```
