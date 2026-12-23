RE-010 #3919: jsonrpsee-types JSON-RPC error code writer (node 115 0x2f1ddc0)
=============================================================================

Target: Linux x86-64 hl-node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only; the
captured binary is never executed.

Result: one window, 0x2f1ddc0..0x2f1dfca (522 B, complete .eh_frame FDE), matches outside its
relocation fields: 482 / 482 bytes outside 10 relocation operands, two clean builds agree.
This is upstream library code (the published jsonrpsee-types crate), registered with dependency
vendored-crates, component foundation, as the other jsonrpsee windows are. It is not
first-party credit for exchange; it was on the exchange-p02 part list by address proximity only.

Reproduce
---------

    cd research/work-items/RE-010-i3919-jsonrpc-error-code-serialize && python3 verify.py
    cd probe && cargo +1.95.0 test --release --offline --locked

The raw output of both commands is in offline.log. tests/test_jsonrpc_error_code_serialize_115.py
re-checks the committed bodies against the target without building.

Observations (from the target bytes)
------------------------------------

- 0x2f1ddc0 reads a u32 tag at [rdi] and jumps through an 8-entry table at 0x64494c. Tags 0..6
  load the constants -32700, -32007, -32600, -32601, -32009, -32602, -32603; tag 7 loads the i32
  at [rdi+4]. That is the variant order and code() of jsonrpsee-types ErrorCode (ParseError,
  OversizedRequest, InvalidRequest, MethodNotFound, ServerIsBusy, InvalidParams, InternalError,
  ServerError(i32)).
- The rest formats the i32 with the itoa two-digit table at 0x644973 and appends it to a Vec<u8>
  (RawVecInner::reserve 0x2f1e460, memcpy through GOT), with overflow-checked index arithmetic
  (the build has overflow checks on).
- The only direct caller is 0x2f1c1e4 inside the registered serde SerializeMap::serialize_entry
  0x2f1c160, so the writer is serde_json::Serializer<&mut Vec<u8>> with CompactFormatter.

Source
------

probe/ is an MIT reimplementation of ErrorCode, ErrorCode::code() and its Serialize impl
(serializer.serialize_i32(self.code())), driven through serde_json::to_writer of a two-entry map.
jsonrpsee-types itself is not vendored in this repository and was not used. Dependencies are the
vendored serde 1.0.229, serde_json 1.0.152 and itoa 1.0.11 (the versions recorded for 115 in
research/work-items/RE-002-node115-data-objects/versions.tsv), patched in by relative path.
Profile: opt-level 3, overflow checks, codegen-units 16, lto false, panic unwind.

Inferences and limits
---------------------

- Matching code shows the type layout (u32 tag, i32 payload at +4) and the code mapping; it does
  not prove which jsonrpsee-types release (0.24.x or 0.26.x) 115 links; both have this enum.
- verify.py binds every relocation operand to its linked destination (the jump table, the digit
  table, memcpy, reserve and the two panic paths) and rejects every single-byte corruption of the
  target body. The contents of the jump table at 0x64494c (rodata) are not part of this window.
