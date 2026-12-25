# EIP-712 struct hash of the signed Agent wrapper (0x14ceb60)

- Component: action-wire; dependencies: none. Issues: #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d8dea0c282`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,068 bytes, 962 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x14ceb60` | 1,068 | main | `EIP-712 struct hash of Agent, the signed wrapper of an L1 action (Eip712::struct_hash)` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

## What the function does

`0x14ceb60` computes the EIP-712 struct hash of `Agent {source, connectionId}`, the wrapper that is signed for an L1 action. Its one
caller is the typed digest at `0x46e1cb0`. Observed steps:

1. Allocate 120 bytes: three 40-byte `ethabi::Token` values.
2. Call the type hash `0x14cef90`. On its error, copy 24 bytes to the result, set tag 1 and free the allocation.
3. Token 0 is `Uint` of the type hash, read as four big-endian words.
4. Token 1 is the field encoder `0x169f9c0` applied to a clone of the string at +0x00 of the input (pointer +0x08, length +0x10).
5. Token 2 is the same encoder applied to the 32 bytes at +0x18, copied to a new vector (`FixedBytes`).
6. `ethabi::encode` of the three tokens, then Keccak-256 (rate 136). The result gets tag 0 and the 32 bytes before the tokens are dropped.

`harness/wire` states this as `keccak256(encode(&tokens))` over `vec![..]` with ethers-core 2.0.14. The type and field names come from the
type hash builder. The struct is an independent definition, not recovered source.

## What decided the match

Earlier packets had the right length with 53 differing bytes: `RE-010-node115-action-struct-hash` (its `negative.json`) and
`RE-010-i3912-agent-hash-cleanup`, which describes the two separate resume calls of the node (+0x3cc and +0x400) where the rebuild had one.
Two things about the build, not the source, make the difference:

* **Default unit count for the dependencies.** The profile must not set `codegen-units`. An explicit 16 is not the default 16: only with
  the default does rustc merge units below its minimum size. With an explicit 16 the sponge of tiny-keccak stays a unit of its own and the thin
  `Keccak::update` and `finalize` are inlined, so the two calls through the GOT (`0x5cda910`, `0x5cdad40`) become direct calls to the sponge.
* **Few units in the crate of `Agent`.** The committed build has three: `Vec<Mark>::weigh` with a copy of the token drop; the 49 push
  wrappers; and the hash together with all 49 `RawVec::grow_one` instances. 2 units also give EQUAL. With 1 unit all fixed bytes and the
  exception table are equal, but one symbol stands for the two token drops `0x1538a50` and `0x14c5020`. With 16 units, or with 3 units and no
  `partition::keep()`, the old 53-byte difference with one resume call returns; with 1 or 2 units and no `partition::keep()` the body has
  1,073 bytes.

## Build devices

`harness/wire/src/lib.rs`, module `partition`: a method without effect on `Vec<Mark>` (3,000 `black_box` statements) and pushes to
vectors of 49 row sizes. They only change which items rustc puts into one unit at `codegen-units = 3`. They are found
by trial and say nothing about the node's own code. In the node, `RawVec` instances (0x14ca7e0 and following) lie near this function.

## Ownership

Registered as `action-wire`: the only caller `0x46e1cb0` and the callees `0x14cef90`, `0x14c5020`, `0x14c5390` and `0x1538a50` are
action-wire, and the action-wire inventory counts this function. The bridge signature steps are users of the digest.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 15 referenced symbols: 10 equal body; 2 not compiled by this harness; 1 static or table; 1 different body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `ethers_core::types::transaction::eip712::encode_eip712_type` | `0x169f9c0` | action-wire ethers-core encode_eip712_type (RE-010-node115-action-struct-hash) | different body: 2505 bytes built, 2467 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-bridge-agent-struct-hash/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-bridge-agent-struct-hash/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
