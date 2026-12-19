# RE-002 · serde_json serialize_entry with Vec<T> values

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

- 0x506ff00, 0x50714d0, 0x508ecb0, 0x5095d50 and 0x509e370 are complete 654-byte .eh_frame FDEs. Each is
  serde default `SerializeMap::serialize_entry` over a serde_json `Compound` (writer `&mut Vec<u8>`, compact
  formatter, `RawValue` arm `unreachable!()` at serde_json ser.rs:641) whose value is a `Vec<T>`: `[`, then
  `T::serialize(elem, ser)` called out of line for each element with `,` between, then `]`.
- Element strides read from the bodies: 296 (0x506ff00), 304 (0x50714d0), 288 (0x508ecb0, as
  `shl 5` + `lea [r12+r12*8]`), 232 (0x5095d50) and 248 (0x509e370). The bodies differ only in that immediate and
  their rel32 fields.
- Element serializer each one calls, with its registered label: 0x506ff00 -> 0x51cce30 (ActionHashAuxEvent,
  node-runtime), 0x50714d0 -> 0x51cd2e0 (EvmActionLogEvent, evm), 0x508ecb0 -> 0x5af6710 (evm_ser SystemTx, evm),
  0x5095d50 -> 0x51cb3e0 (TradeAuxEvent, orderbook), 0x509e370 -> 0x51cb290 (BlockEventWrapper, abci). Each window
  carries that element owner's component and the `vendored-crates` dependency tag (the code is serde/serde_json
  generic); census.py asserts the callee is in the record's relocation destinations.
- Already registered, no credit here: 0x5070650 (same 304-stride body, calls 0x5b64260) is
  `node115-evm-compact-block-5070650`. 0x50714d0 was on main only as the bulk copy `node115-dcopy-50714d0`;
  `census.py --register` replaces that entry with this compiled body.

## Reconstruction

[harness/](harness/) builds serde_json 1.0.152 (`raw_value`) and serde 1.0.229 with Rust 1.95.0, ThinLTO,
`overflow-checks`, tikv-jemallocator 0.6.0 and default codegen units. Element types are **layout stand-ins**:
`E<n>([u64; n/8])` for each stride, with a never-inlined, visibly fallible `Serialize`, used as `Vec` fields of ten
derived structs so that each `serialize_entry` instance has several callers. A `collect_str` user keeps
`format_escaped_str_contents` out of line, and `Vec::reserve` calls with other element sizes keep
`do_reserve_and_handle` unspecialised, as in node 115. These are build devices, not claims about node source.

## Result

Counts from `census.py --verify` (see `offline.log`): 5 windows, 3,270 bytes, 3,062 raw-equal bytes, 260 bytes of relocation fields, 5 distinct compiled bodies, and no other differing byte. Callee roles against registered labels: 40 same.

## Scope and unknowns

- Matched: the instruction bytes of these functions. Their rel32 fields (element serializer, escape helper, reserve,
  panic data, GOT slot) are relocations whose node 115 destinations records.json keeps.
- Not identified: the structs that own the `Vec` fields (the element types are known only from the callee labels
  above; the harness uses layout stand-ins).
- Reproduce: run the commands in offline.log from the repository root. The build needs `RUSTFLAGS="-C save-temps"`
  (census.py reads the post-LTO `.rcgu.o` objects) and `CARGO_TARGET_DIR=$TMPDIR/vepk`.
