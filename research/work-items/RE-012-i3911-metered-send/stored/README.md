# RE-012 #3911 · Does the mempool sender copy the rejected item intact?

Transport. Linux x86-64 node #115 only, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6fbce5931b plus the [parent sender comparison](../README.md).
This extends its 523-byte candidate for 0x2cedf60..0x2cee106.
It retains the original comparison. No gate or registration request.

## Observations

The three mempool.rs calls at 0x2e0dbfa, 0x2e1b3dd and 0x2e1e913 in the
parent records reach the same sender. The direct calls at 0x2cee0ce
and 0x2cee0f3 both target 0x2c9b1b0..0x2c9b234. The former is followed by
the counter decrement. The latter is on the unwind path.

[probe.rs](probe.rs) keeps the same message type through a transparent
wrapper. An out-of-line Drop implementation releases its field exactly
once. The same [sender](../channel.rs) and roots with two codegen units
give 422 bytes. With three units the wrapper build is 789 bytes and
includes allocation in the sender. The unwrapped three-unit build had
inlined part of the ordinary drop. The new build preserves both sibling
sender bodies and their relocation lists from the parent packet.

| FDE | Raw equal | Equal outside six compiler fields | Equal LSDA bytes |
|---|---:|---:|---:|
| 0x2cedf60 | 365/422 | 365/398 | 36 |
| 0x2c9b1b0 | 110/132 | 108/108 | 16 |

[Static replay](check.py) uses the full STT_FUNC and native FDE.
It checks CFI after placement fields and binds every excluded four-byte
PLT32 or GOTPCREL operand with addend -4. It leaves the indirect call
at +286 unmasked. The drop bytes also equal the earlier build's unwind
helper. The 132-byte function was previously compared under node-runtime
and gets no new credit. The matches stop at the immediate endpoints.
In particular, the Parent release at 0x2c9cbf0, the Arc slow release
at 0x5a8e7c0, allocator bodies and the runtime wake target remain outside
this claim. The original release boundary and source type names are inferred.

## The 33 remaining bytes

Every differing non-relocation byte is in the seven moves at
0x2cee0aa..0x2cee0cb. [Records](records.json) give each store as
instruction offset, destination byte, source byte and length.
The tag comes from CL, the tail from rsp+96 through rsp+142.
Native writes start at 32, 17, 1, 0. The object writes at 0, 1, 17, 32.
Byte 32 is written twice. Both stores use the same byte at rsp+127,
so reversing them preserves this byte. The tag and all remaining bytes
have a single writer each. This describes byte provenance on the
straight-line rejection path, without assuming all byte patterns are
valid messages. No instruction is reordered or masked for comparison.
Next test whether late aggregate splitting can issue the tail stores
before the tag in all three sends.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and Rust
1.95.0. Use the parent locked dependencies and both independent message
builds. No captured or rebuilt executable runs. The verifier rejects
one-byte shifts of the overlapping source, changed endpoints, and
boundary corruption. It compares the complete [offline output](offline.log)
against the records on replay.

```sh
p=research/work-items/RE-012-i3911-metered-send
w=work/i3911-stored-replay
bash "$p/build.sh" "$w"
python3 -B "$p/check.py" "$w"
bash "$p/stored/build.sh" "$w"
python3 -B "$p/stored/check.py" "$w" >"$w/stored.log"
diff -u "$p/stored/offline.log" "$w/stored.log"
(cd "$p/stored" && sha256sum -c MANIFEST.sha256)
```
