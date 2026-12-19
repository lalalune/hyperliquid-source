# RE-002 · rmp-serde bin read as a u8 sequence: next_element_seed for two outcome structs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node was only read, never executed.

## Observations

- 0x4e15500 and 0x4e16260 are complete 241-byte .eh_frame FDEs. Each is serde_core's
  `<value::SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error> as SeqAccess>::next_element_seed`:
  take the next byte, bump the count (overflow panic), hand it to the element type as an integer, and return the
  error that `Error::invalid_type(Unexpected::Unsigned, &visitor)` builds through
  `<rmp_serde::decode::Error as de::Error>::custom` (0x4892290, registered) with the text
  "invalid type: {}, expected {}".
- rmp-serde 1.3.0 `any_inner` (decode.rs around line 608) builds this `SeqDeserializer` when a msgpack bin meets a
  visitor that does not take bytes, so each struct read from a byte string gets one.
- The visitor vtable each one passes leads (RELATIVE relocation at vtable+0x18) to an `expecting` function that writes
  "struct SettledOutcomeHistory" (0x4e15500, vtable 0x649ac18) and "struct OutcomeTracker" (0x4e16260, vtable 0x649ab58).
  The two bodies differ only in the stack frame size (0x170 and 0x230) and their rel32 fields.
- Callers: 0x4e15500 from 0x483de76 in 0x483d220 (a struct visit_seq over bytes, on main only as the bulk copy
  `node115-dcopy-483d220`); 0x4e16260 from 0x47dbf1f in 0x47db550 (unregistered, owner table: assets).

## Reconstruction

The harness is the one of [RE-001-node115-foundation-bytes-visit-seq-cgu](../RE-001-node115-foundation-bytes-visit-seq-cgu/)
(its `build.sh`, unchanged, built with 2 codegen units): serde 1.0.229, rmp-serde 1.3.0, Rust 1.95.0, thin LTO,
v0 symbol mangling. `OutcomeTracker` and `SettledOutcomeHistory` are that harness's reconstructions
(`harness/l/src/oracle_hip3.rs`); here only their size reaches the compared bytes (the frame size). census.py takes
every post-LTO `next_element_seed` of this kind, compares it with each unregistered FDE of the same length, and keeps
a match only if the bytes outside relocation fields agree, the named callee role agrees with the registered label at the
target, and the `expecting` text in #115 is "struct " plus the element type named in the compiled symbol.

## Result

Counts from `census.py --verify` (see `offline.log`): 2 windows, 482 bytes, 428 raw-equal bytes, 56 bytes of relocation fields, 2 distinct compiled bodies, and no other differing byte. Callee roles against registered labels: 2 same.

## Scope and unknowns

- Matched: the instruction bytes of these two functions. The rel32 fields (error constructor, Unexpected Display,
  format template, visitor vtable, panic Location and GOT slot) are relocations whose #115 destinations records.json keeps.
- Generic serde_core code: the windows carry the `vendored-crates` dependency tag and the component that holds most
  registered windows of these two structs (exchange). The callers belong to other components (risk, assets).
- Not done: 0x4e17580 (320 B) and 0x4e17fd0 (378 B), other SeqDeserializer functions on this part list.
- Reproduce: run the commands in offline.log from the repository root.
