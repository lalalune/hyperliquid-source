# RE-002 node #115: jsonrpsee response writers into BoundedWriter (partial)

Issue #11389 (part of #3929). Node #115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

**Result.** Fifteen functions that had no window, 8,549 bytes, match a rustc 1.95.0 ThinLTO build of jsonrpsee-types
0.26.1 / jsonrpsee-core 0.26.1 / serde_json 1.0.152 (relocation-qualified; raw-equal bytes in comparison.json and offline.log):

- 0x260cb30 (648 B): <Compound<&mut BoundedWriter, CompactFormatter> as SerializeStruct>::serialize_field::<ErrorObject>, the
  error member of Response::serialize.
- Fourteen Response<T>::serialize::<&mut serde_json::Serializer<&mut BoundedWriter>> bodies: 0x260a260 (T = U256), 0x260a4e0
  (alloy Bytes), 0x260a740 (Option<X>, X not identified), 0x260a990 (bool), 0x260aba0 (Option<X>, X serialized by 0x299e250,
  registered as Block), 0x260adb0 (String), 0x260afa0 (Option<Vec<X>> through collect_seq 0x255bc60), 0x260b1d0 (alloy B256), 0x260b360 (a 0x80-byte
  struct, probably alloy FeeHistory), 0x260b560 (Option<Vec<X>>), 0x260b840 (Option<U256>), 0x260baf0 (U64), 0x260bd60 (T whose serialize is the
  out-of-line call 0x25bd2a0, registered elsewhere as Vec<Log>), 0x260bf60 (Option<X>, X the element of 0x255bc60).

offline.log holds the commands and their output, including a fresh rebuild that equals the stored record.

## Observations

- 0x260cb30 writes the key error, then the object: code through the i32 writer 0x25fb620 (itoa, equal code) after a jump
  table over the seven named ErrorCode values (-32700, -32007, -32600, -32601, -32009, -32602, -32603: ParseError, OversizedRequest,
  InvalidRequest, MethodNotFound, ServerIsBusy, InvalidParams, InternalError; other codes go through the i32 writer),
  then message and, when present, data. ErrorObject::serialize is inlined.
- The Response layout is jsonrpsee-types 0.26 (an extensions word between id and jsonrpc: jsonrpc at id+0x20); 0.24.7 gives
  id+0x18 and other code. In #115 each Response<T>::serialize has one caller, MethodResponse::response::<T> (0x22d0xxx), and
  Id::serialize 0x2d11010 has 14 callers, all in 0x260a260..0x260c196 (direct call scan over .text).
- Codegen units decide these bodies. #115 keeps serialize_field::<Id> inlined into each Response body but Id::serialize out of
  line, and Response::serialize out of line from its caller. That needs jsonrpsee_types::response, serde_json::ser and
  jsonrpsee_types::error in one unit, and jsonrpsee_types::params and jsonrpsee_core::server in others. In #115, 0x2d11010 lies
  between jsonrpsee_types::params functions (invalid_params 0x2d10d80, Id deserialize 0x2d11270), away from the serde_json
  unit at 0x260xxxx. The harness gets the same split at codegen-units = 4 with module pz, 100 ParamsSequence::next::<D<N>> users
  that enlarge the params unit. The split was designed offline with
  research/work-items/RE-012-node115-tcp-write-polls/cgusim.py (a diagnostic run, not part of the recipe). The same harness at
  codegen-units = 2 without pz gives only 0x260cb30 (the earlier record of this packet). pz is a build device, not a claim
  about the node.
- Interior mutability: 0x260aba0 and 0x260bf60 reload the payload tag after every call (cmp dword [r14], 4; a 16-byte
  pcmpeqb for the u128 tag), where a Freeze T lets LLVM keep it in a register. A Cell<u64> field in the stand-in (module sc)
  gives the #115 code, so these X are not Freeze (an alloy OnceLock hash cache would do this; not proved). 0x260a740 and
  0x260b560 match with a Freeze stand-in.
- 0x260afa0 calls collect_seq 0x255bc60 with (serializer, &Vec); 0x255bc60 has a second caller 0x25a450e elsewhere. With
  both callers in one unit LLVM promotes &Vec to (ptr, len); the harness type W128 takes collect_seq's address instead, a
  build device that keeps the &Vec argument.
- 0x260b1d0 calls serialize_entry::<str, Cow<FixedBytes<32>>> 0x2595d80 (registered elsewhere), which has six callers in
  node #115, five of them in 0x2989xxx. The harness inlines it unless its address is taken (type CBA, a build device).
- 0x260b360: its T::serialize 0x22e0850 (729 B, uncompared) writes gasUsedRatio and blobGasUsedRatio  and calls the Vec<f64> entry writer 0x25a0a10 twice: alloy-rpc-types-eth FeeHistory has exactly
  these two Vec<f64> fields and is 0x80 bytes. 0x22e0850 is not compiled here, so the type stays a stand-in (fee_strings.py; output
  in offline.log).
- Two users per out-of-line T::serialize (Option<X> and Option<Vec<X>>, Blk2 and Vec<Blk2>) keep T::serialize out of line.

## Not claimed

- The identity of X in 0x260a740 / 0x260b560 (a 0x240-byte value whose serialize is 0x299db20) and of the T behind 0x260bd60:
  the harness uses stand-ins (module standin, String-element Vec); those callees are recorded, not compared.
- 0x25a0a10 and 0x260fbd0 (serde TaggedSerializer::serialize_map) are not reached.
- write_all 0x22f2f70 has other code than the harness BoundedWriter write_all (recorded, not compared).
- String constants: our objects merge short key strings into longer constants; the operand check compares exactly the
  bytes the code passes on (the length immediate after the lea; for serde_json's bool writer, which computes the length,
  the word true or false; a constant read in place, such as a 16-byte pcmpeqb operand, over the operand width). The ErrorCode jump table is checked only for lying in .rodata with 8 entries that land inside
  the function, not for its contents.
- The windows are tagged dependency vendored-crates, component foundation, as in RE-002-i3929-json-bounded-seq-p10, whose
  rebuild.py this one extends. The harness modules t, u, v, pp, pq, pr, tg, pz and sc are extra users from the codegen-unit
  search; they are build devices.

## Reproduce

    python3 rebuild.py                      (replay against the target)
    python3 rebuild.py --build NEW_DIR      (rebuild with cargo +1.95.0 --offline --locked; must equal the stored record)
    python3 tools/run_tests.py --only tests/test_jsonrpsee_response_p10_115.py
