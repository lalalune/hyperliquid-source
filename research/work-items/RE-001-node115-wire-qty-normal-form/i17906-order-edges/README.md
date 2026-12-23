# RE-001 #17906 · Bind WireQty conversion and cleanup to Rust Order serializers

Action-wire and assets, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference main 3f6a6771aca1cf33438d15bd37043335fc4910fa.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 x86-64 detail
and pyelftools 0.33. Static only. The replay requires the exact sibling
caller-unwind output, including the target digest and all 48 FDEs.

```bash
d=research/work-items/RE-001-node115-wire-qty-normal-form/i17906-order-edges
python3 -B "$d/edges.py" > work/order-edges.txt
diff -u "$d/results.txt" work/order-edges.txt
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The earlier packet established first-result ownership on 20 second-call
pads. It did not test those edges against Rust object symbols. This
comparison uses RE-010-alt-action-serializers/{bodies.bin,comparison.json}
at the revision above. Input hashes, ELF VAs, complete FDE lengths,
target and object body hashes, object offsets, raw counts and every mask
offset are in results.txt. For each checked edge the log records call VA,
field offset, relocation type, symbol, destination, bytes and rejected field.

All 20 cleanup paths converge on mov rdi,rbx and call 0x63f0a50.
The PLT jump ff2522d70f00 reads 0x64ee178. Its .rela.plt JUMP_SLOT
names _Unwind_Resume. In 19 archived Order::serialize bodies, both
decimal PLT32 fields resolve in the node to 0x41c57f0. The landing
GOTPCREL for _rjem_sdallocx addresses 0x64df4a0, relocated to
0x635de30, and the resume PLT32 points to that PLT stub. For example
0x28923f0 has these four fields at offsets 50, 66, 702 and 710.

## Implementation and comparison

The independent Rust model in src/node115-alt-trading-action-serialize
(src/types.rs, From<Order> for OrderWireSerde) converts limit_px then sz.
This supports interpreting the first retained String as p and the failed
second conversion as s. Field names are inferred. The model decimal
implementation uses formatting and trimming. Matching its caller does
not establish helper body identity. See RE-010 for archived build
provenance and the sibling tests.txt for the 31-test Linux replay.
No new Rust builds or new byte registrations claimed here.

Across 19 full bodies 15,262 of 17,153 bytes match raw and all 15,109
outside four-byte relocation fields match. All 76 selected references
have addend -4 and agree with the indicated destination. XOR 1 on each
masked displacement preserves masked equality but changes all 76
resolved addresses when tested independently.

## Results and limitations

0x2893980..0x2893c79 has the same cleanup and resume pattern but no
record at this start in that archive. No source credit for its 761 bytes.
Other relocations, indirect runtime binding, full helper identity and
hosted shards remain open. No gate requested. Next compare that missing
caller's full extent against the buffered serializer variants.
