# RE-001 #3914 · SubBuilder Debug and the vector callback counterexample

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base `cf51c042c7`. Scope is the
existing l1-shared FDE `0x5941770..0x594184d`. All other addresses are
dependency checks or negative evidence. The registry stays unchanged.
No byte credit is requested. The [16-unit follow-up](../RE-001-node115-l1shared-high-orderbuilder/)
resolves the vector mismatch for a separate build configuration.

## Observations

The formatter reads through a reference and passes a 20-byte field
at offset 8 and an eight-byte field at offset 0 to DebugStruct::field.
The first vtable at `0x64b11a8` has size 20, alignment 1 and callback
`0x4301aa0`. The second at `0x64b6b00` has size and alignment 8 and
points to the Decibps reference formatter at `0x53d4ce0`. Field names
and lengths are builder (7) and share (5).

The first callback copies 20 bytes and consumes the User formatting
template at `0x438f6b`. The Display chain through `0x150d0c0` and
`0x5bb78a0` selects alternate LowerHex through a reference wrapper.
The 1,088-byte body at `0x5bb7fe0` checks the alternate flag, emits
the optional 0x prefix and has 20 calls using the same two-digit hex
template. Using write! for the prefix reproduces this body. A trial
with Formatter::write_str and a borrowed array loop produced 1,094
bytes. The names Address and Bytes and the crate boundary are inferred.
The probe establishes a compatible representation and call chain.

## Evidence

Change types: non-ui

Test results: Static replay on Linux x86-64 using Python 3.12.3, GNU
binutils 2.42 and rustc 1.95.0 (59807616e). Only std is required.
The probe and captured binary are never run.

```sh
d=research/work-items/RE-001-node115-l1shared-high-subbuilder
python3 -B "$d/verify.py"
python3 -B -O -m unittest -v tests/test_l1_shared_high_subbuilder_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Two isolated ThinLTO builds produce the same unmodified
object section and linked evidence. This comparison excludes the 11
additional equal bytes in the historical placed result and reports **192/221 raw and 189/189 outside
relocations**. The earlier census remains the attribution record.
The object and linked fields agree on seven PC32 fields and one
GOTPCREL. Node text lacks static relocation records. The verifier
decodes instruction forms and destinations in both images, checks
string lengths, GOT and vtable entries, and compares 13 endpoint bodies
outside their own relocations. It also checks the Decibps dispatch and
the user address formatting chain through all 20 template references.

Runtime logs: [offline.log](offline.log) and [records.json](records.json)
record the commands, raw differences, endpoints and 151 rejected
mutations. The adjacent OrderBuilderInfo reference at `0x5940be0` is a
separate negative control. Its outer body matches outside relocation
fields, but the vector callback selected at displacement offset 141
has a 514-byte probe FDE versus 205 bytes at `0x5b08c30`. That entry
remains unchanged. The vector implementation, transitive runtime
helpers, caller-supplied writers and unwind identity remain open.
