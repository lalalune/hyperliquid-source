# RE-009 — rmp-serde serialize_field::<Option<Address>> for key "to" (1 window, 313 B)

Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis and independently compiled code only; the node did not run.

## Result

0x5b6bf30 (313 B) is rmp-serde 1.3.0
`<Compound<&mut FallibleWriter, DefaultConfig> as SerializeStruct>::serialize_field` instantiated for a
field named "to" whose value compiles as `Option<alloy_primitives::Address>`: when `is_named` is set it
writes the key "to", then on tag byte 1 tail-calls the out-of-line FixedBytes<20> serializer on the
20 bytes at +1, otherwise pushes MessagePack nil (0xc0) into the FallibleWriter Vec inline.
The committed probe (probe/, rustc 1.95.0, ThinLTO, 16 codegen units) compiles it to 313 bytes; the
harness census over every node FDE of that size finds exactly this one, 293 of 293 bytes outside its
five relocation fields equal (records.json, offline.log).

## Observed in #115

- Only caller found: 0x5b5f410 (already registered as node115-dcopy-5b5f410, a differing-callee copy of
  the HyperEVM Eip1559 MessagePack writer 0x2332430). Its keys are chainId, nonce, gas, maxFeePerGas,
  maxPriorityFeePerGas, to, value, input.
- The key string "to" is at 0x93e4a4; the tail callee 0x4e2e850 is the already registered
  FixedBytes<20> writer for &mut rmp_serde::Serializer<&mut FallibleWriter> (node115-evm-blockw-4e2e850).
- Lead: the unchanged RE-002-node115-deps-wave-codec probe compiles the same body for
  serialize_field::<Option<Octets<N>>> with key "maybe"; the only byte difference outside relocations
  is the key length (mov edx,5 vs 2), see offline.log (lead_diff.py prints it from a codec probe build).

## Negative control

The same probe with `to: TxKind` (alloy-primitives 1.7.3, whose Serialize is `self.to().serialize`)
compiles no 313-byte serialize_field: its TxKind serialize_field is 156 B and the census over
same-size FDEs is empty for every compiled serialize_field (offline.log).
So the field at 0x5b6bf30 compiles as Option<Address>, not as TxKind, under these settings.

## Not shown

The concrete struct that owns the field is not established (the caller is a differing-callee copy whose
type the registry marks as not established). The Eip1559 struct in the probe is a stand-in that only
supplies the caller. Layout-equivalent types (a one-byte-tag Option of a 20-byte value serialized
through FixedBytes<20>) are not excluded.

## Reproduce

    python3 research/work-items/RE-009-node115-option-address-field-rmp/check.py --out SCRATCH
