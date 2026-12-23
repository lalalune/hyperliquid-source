# RE-012 #11360 | Outer B2 request error dispatch

Transport and node runtime. Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base feb1ce6c299be76d65600031d43d9ec34aa1c004.

## Evidence

Change types: non-ui

Proof of change: rpc-error-release modeled conversion as a token and
stopped before 0x5a6b9af. This replay interprets 0x4ece230 on synthetic
string triples holding the two observed rpc-integer-display messages.
It reconstructs the argument pair from 0x5a6b971..0x5a6b9af and enters
the write engine directly with a recording sink. [Native bytes](native.txt)
include relative relocation pairs, half-open ELF VA FDEs with SHA-256
and the union of visited instructions.

0x4ece2a0 puts the triple at +56 after a pointer to 0x649e478 and
48 bytes of capture storage. With cached byte 0x6500059 modeled as
one, 0x5c8afb0 sets the first capture word to one. Other capture bytes
are opaque. 0x1457050 dereferences the handle. 0x1456ae0 calls slot
+8 to get the string and 0x649ddd8. The nested write uses 0x1455e50
and slot +32 to reach 0x581fe80 and the string padding routine.
The default flags produce two writes with no extra padding.

Test results: [offline.log](offline.log) records 15/15 checks across
exact and spare capacities and an empty synthetic control, each with
success and failure at either write. The harness explicitly calls the
first table slot after each test. 0x4ecddc0 releases nonempty capacity
then 80 bytes. Both corrupt capacities were rejected by the modeled
allocator. The caller's behavior after sink failure remains open.

Runtime logs: offline interpretation only. Allocation, free and sink
are scripted. No captured code runs natively. No network, production
edits, Rust build, compiled comparison, masks, registration or gate.
Next check actual string growth and the caller's result tag.

## Reproduce

From repository root with Python 3.12.3 and Capstone 5.0.7.

```sh
set -e
p=research/work-items/RE-012-i11360-client-certificate-maps/rpc-request-display
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work/i11360
python3 -B "$p/outer.py" >work/i11360/out 2>work/i11360/trace
diff -u "$p/offline.log" work/i11360/out
diff -u "$p/native.txt" work/i11360/trace
```
