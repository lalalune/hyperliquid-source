# RE-010 · SignedAction JSON writer (0x5923350, 0x2d3dd50)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

- Question: which source produces the two 445-byte compact-JSON writers of the signed action envelope?
- Claim: both complete .text FDEs (890 bytes, 775 raw-equal) equal one compiled body outside its relocation fields.
  All 12 string operands (keys signature, vaultAddress, action, isFrontend, nonce, expiresAfter in both copies) read the compiled strings,
  and every direct call lands on a complete FDE start. Registry: shard research/byte-windows/fp-action-wire.json,
  ids node115-signed-action-json-*. Neither extent was registered on main before this packet (no copy entries replaced).
- Status: matched outside relocations. The action type parameter is a stand-in (see below), so the callees are not claimed.

## What the body does (observed in #115)

The writer opens the object with { on the Vec<u8> writer and keeps serde_json Compound::Map { state: First } on the stack (word 0x100).
Fields, in emitted order, with their offsets in the 0x168-byte value:

| Key | Offset | Condition | Entry writer called (0x5923350 / 0x2d3dd50) |
| --- | ---: | --- | --- |
| signature | +0x100 | always | 0x5077ea0 / 0x25b6060 |
| vaultAddress | +0x150 (Option tag) | tag == 1 | 0x5072c50 / 0x25979f0 |
| action | +0x10 | always | 0x50979c0 / 0x25b0d90 |
| isFrontend | +0x165 | byte == 1 | 0x5079cc0 / 0x259ef80 |
| nonce | +0x148 | always | 0x5079ee0 / 0x2590e90 |
| expiresAfter | +0x0 (Option<u64>) | tag != 0 | 0x59d7540 / 0x2e46a30 (SerializeStruct::serialize_field<Option<u64>>) |

Every field after the first checks the Compound variant and returns serde_json invalid_raw_value (Error::syntax code 10 through the GOT)
for the RawValue variant. The closing } is written with Vec::extend_from_slice (0x5b2c010 / 0x231e050).
Callers: 0x5923350 from the consensus signed_actions writer 0x5090810 (4 call sites); 0x2d3dd50 from 0x2ae816e and 0x2cb396e (node-runtime, hl_node.rs).

## Source

harness/src/main.rs. The struct layout is the one modelled in src/node-runtime/src/peer_sync/mempool/record.rs
(action, signature, vault_address, is_frontend, nonce, expires_after; rustc places expires_after at +0 and action at +0x10).
The impl is hand-written because the JSON order differs from the memory order. Two source details decide the bytes:

1. The field references are bound by destructuring self after serialize_struct. With field access at each use (record.rs as written),
   rustc folds the address into the compare (cmp byte [rbx+0x150], 1) and the body is 453 bytes; #115 first computes lea rcx,[rbx+0x150]
   and compares through rcx (445 bytes).
2. The isFrontend test is !Not::not(is_frontend), the test serde_derive emits for skip_serializing_if = "std::ops::Not::not".
   A plain if *is_frontend gives cmp byte [rcx], 0 / je instead of cmp byte [rcx], 1 / jne.

The field count goes through a never-inlined helper as in record.rs; serde_json ignores the length, so the call is removed.
A derived Serialize (fields declared in JSON order with skip_serializing_if) changes the layout (signature moves to +0x10) and is not the source.
These alternatives were tried in scratch builds of the same harness and are not replayed by this packet.

Act ([u64; 29] + u64, 240 bytes, align 8) stands in for the action payload. Its entry writer is a relocated call target, so the compared
bytes do not depend on it beyond size and alignment. The writer type is serde_json::Serializer<&mut Vec<u8>>; #115 reads the Vec through
one pointer ([rsi]) the same way, and the real writer type is not otherwise established. Ten call targets have a different FDE length
from the compiled callee (callee_extent_differs), as expected for different payload types and codegen units; they are recorded, not claimed.

Owner: action-wire. SignedAction is the signed action envelope (action, signature, vaultAddress, nonce, expiresAfter, isFrontend);
its writers are called from consensus and node-runtime code.

## Reproduce

rebuild.py --build DIR compiles harness/ (serde 1.0.229, serde_json 1.0.154 with raw_value and unbounded_depth, release, thin LTO,
overflow checks, 16 codegen units) with rustc 1.95.0 (offline, locked) through the fixed path /tmp/node115-signed-action-json,
with -C save-temps -C symbol-mangling-version=v0. It selects the function named in SELECT and compares it with every complete #115 FDE
of the same length that no other packet registers: all bytes outside relocation fields equal, string operands equal, direct calls on FDE starts.
--write stores bodies.bin and comparison.json and registers the windows. Without arguments it replays the stored files (including a
one-bit corruption control and a one-byte shift control per window, which must fail). The script is the one of
RE-001-node115-keyword-map-newtype-shims with the selection, owner, label and shard changed. offline.log has the two clean builds and the replay.

| Measure | Value |
| --- | ---: |
| Windows (complete FDEs) | 2 |
| Bytes compared | 890 |
| Raw-equal bytes | 775 |
| String operands checked | 12 |
| Negative controls failing as expected | 4 |
| Distinct compiled bodies | 1 |
