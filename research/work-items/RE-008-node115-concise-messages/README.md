# Short forms of the consensus messages

- Component: consensus; dependencies: none. Issues: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `1195a2a5c1`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (3,827 bytes, 3,698 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4e2bbb0` | 1,447 | main | `types::Block::concise` |
| `0x57e7f20` | 960 | main | `server::message::InMsg::concise` |
| `0x57e82e0` | 1,420 | main | `server::message::OutMsg::concise` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

The three functions make the short form of a consensus message: `0x57e7f20` for received messages, `0x57e82e0` for sent ones, `0x4e2bbb0` for a block in either. Names in the harness are descriptive, not recovered.

What the node code shows:

- **Block** (`0x4e2bbb0`, 0x130 bytes to 0xf8 bytes). It keeps the proposer, the time, the batch hashes by reference, the block hash and `parent round + 1`, which saturates at `u64::MAX`. The certificate is the parent's own QC. For a TC parent it is the extra QC if there is one, else the TC's high QC. The signers are reduced to addresses. A TC parent also gives the TC projection of `0x4e2a3c0`, inlined here.
- **Received messages** (`0x57e7f20`). A transaction becomes its keccak-256 hash. A response keeps the request, the number of rows and the hash of the last row. Vote, beat and ack are kept by reference.
- **Sent messages** (`0x57e82e0`). As above, but vote and ack also carry a copy of the validator address. A block with its batches becomes the batch hashes, the block's round and time, the length of its encoding and the sum of `32 + length` over its transactions. That sum saturates at `u64::MAX`.
- The bundle is encoded only to learn its length. An encoding error is dropped and counts as length 0. The time of the encoding is measured and not used.

Limits: `encode`, the signed-payload hash and `check` are stand-ins. The sorted map keeps up to 64 rows in the ring, as 0x4dbffc0 does (`cmp rdx, 0x40; jbe`), but its body here is not that function. Only the call sites are compared, and each is bound to a node address by that call site. In `0x57e82e0` the encoder is bound to `0x5822c50`; its element type is not established by this packet. `limited`, `others`, `discard_errors` and `keep` exist only to keep functions out of line. The source forms that gave equal code (`overflowing_add` in the sum, the validator read through a second match on the message) are one possible spelling, not a recovered one.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 19 referenced symbols: 10 equal body; 5 different body; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<T,I>>::from_i` | `0x5acc370` | Consensus Vec<Address> from signature keys (RE-008-i3926-consensus-relocations-wave4) | different body: 1271 bytes built, 856 in the node |
| `types::l1_map::build` | `0x4dbffc0` | exact copy of node115-fp-consensus-4dc0200; every callee and data referent is eq (RE-001-node115-exact-copy-registration) | different body: 242 bytes built, 289 in the node |
| `types::digest_of` | `0x57e8d40` | Consensus hashing and admission: hash a signed payload (RE-008-i3926-consensus-relocations-wave4) | different body: 25 bytes built, 831 in the node |
| `server::codec::encode` | `0x5822c50` | node115 serialization clean-room encode_to_vec_ref::<Arc<MainBox>>.. (793 B, 12  (RE-005-node115-serialization-relocations-raw-equal-wave2) | different body: 68 bytes built, 793 in the node |
| `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T,I>>::from_iter` | `0x5ba6950` | nothing | different body: 1270 bytes built, 1271 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-concise-messages/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-concise-messages/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
