# RE-009 #3923 — alloy-primitives TxKind::serialize for rmp-serde (2 windows, 506 B)

Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis and independently compiled code only; the node did not run.

## Result

0x26e5610 and 0x3f47010 (253 B each) are the published alloy-primitives 1.7.3 function
<TxKind as Serialize>::serialize (self.to().serialize(serializer)) instantiated for
&mut rmp_serde::Serializer<&mut Vec<u8>>: tag byte 1 (Call) calls the out-of-line Address serializer on
the 20 bytes at +1; otherwise it pushes MessagePack nil (0xc0) through the Vec writer and returns Ok.
The probe compiles it to 253 bytes; the harness census over every node FDE of that size finds exactly
these two, each 241 of 241 bytes outside its three relocation fields equal, every field bound to a
destination consistent with the compiled relocation (records.json, offline.log).

## Observed in #115

- 0x26e5610 is called from the HyperEVM Legacy and Eip2930 MessagePack writers 0x2331bf0 and 0x2332eb0
  (and 0x233af30) and calls the 780-byte FixedBytes<20> serializer 0x298ac30.
- 0x3f47010 is called from 0x44ec9f0, 0x44ed9b0 and 0x44fbeb0 and calls the 795-byte serializer 0x3d40000.
- Both twins differ only in branch displacements and that one callee.

## Build settings that matter

- const-hex must be 1.14.x (RE-002-node115-data-objects versions.tsv lists 1.14.0 and 1.14.1 for #115).
  With the default resolution (1.20.0) the hex path calls out of line, Address::serialize becomes small
  enough to inline and TxKind::serialize grows to 349 B (negative control in offline.log).
- The same build emits the 780-byte FixedBytes<20> serializer, which the census finds at 0x298ac30
  and 0x4e2e850; those extents are already registered (node115-evm-blockw-*) and are not credited here.

## Not shown

The alloy-primitives version is taken from the label and the crate inventory (three versions are
present in #115; 1.5.2 and 1.6.1 were not tried). The probe structs Legacy, Eip2930, Other and Addrs
are stand-ins that only supply callers.

## Reproduce

    python3 research/work-items/RE-009-node115-alloy-txkind-rmp/check.py --out SCRATCH
