# RE-002 node #115: jsonrpsee response writers into BoundedWriter (partial)

Issue #11389 (part of #3929). Node #115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

**Result.** One function that had no window, 0x260cb30 (648 bytes), matches a rustc 1.95.0 ThinLTO build of serde_json 1.0.152
<Compound<&mut BoundedWriter, CompactFormatter> as SerializeStruct>::serialize_field::<jsonrpsee_types::ErrorObject>, the
error member of jsonrpsee-types 0.26.1 Response::serialize, with jsonrpsee-core 0.26.1's private BoundedWriter. The window
is relocation-qualified; 512 of 648 bytes are raw-equal. offline.log holds the commands and their output, including a fresh
rebuild that equals the stored record.

## Observations

- 0x260cb30 writes the key error, then the object: code through the i32 writer 0x25fb620 (itoa, equal code) after a jump
  table over the seven named ErrorCode values (-32700, -32007, -32600, -32601, -32009, -32602, -32603: ParseError, OversizedRequest,
  InvalidRequest, MethodNotFound, ServerIsBusy, InvalidParams, InternalError; other codes go through the i32 writer),
  then message and, when present, data. ErrorObject::serialize is inlined.
- 17 uncompared functions near 0x260a260..0x260fbd0 (on the vendored-crates-p11 part list) call it or its siblings. They are
  Response<T>::serialize::<&mut serde_json::Serializer<&mut BoundedWriter>> for many T. The Response layout is jsonrpsee-types
  0.26 (an extensions word between id and jsonrpc: jsonrpc at id+0x20); 0.24.7 gives id+0x18 and other code.

## Not claimed

- The Response<T> serializers themselves. They need a codegen-unit split this harness does not reach (see the run notes):
  serde_json::ser and jsonrpsee_types::response in one unit, jsonrpsee_types::params (Id::serialize) and the server module
  elsewhere, jsonrpsee_types::error with serde_json::ser. The harness keeps the stand-in result types (module standin) and
  extra users (modules t, u, v, pp, pq, pr) used in that search; they are build devices, not claims about the node.
- write_all 0x22f2f70 has other code than the harness BoundedWriter write_all (recorded, not compared).
- String constants: our objects merge short key strings into longer constants; the operand check compares exactly the
  bytes the code passes on (the length immediate after the lea). The ErrorCode jump table is checked only for lying in
  .rodata with 8 entries that land inside the function, not for its contents.
- The window is tagged dependency vendored-crates, component foundation, as in RE-002-i3929-json-bounded-seq-p10, whose
  rebuild.py this one extends.

## Reproduce

    python3 rebuild.py                      (replay against the target)
    python3 rebuild.py --build NEW_DIR      (rebuild with cargo +1.95.0 --offline --locked; must equal the stored record)
    python3 tools/run_tests.py --only tests/test_jsonrpsee_response_p10_115.py
