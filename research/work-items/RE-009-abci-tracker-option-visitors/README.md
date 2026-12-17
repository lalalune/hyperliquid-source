# RE-009 #3923 · Optional tracker fields in the ABCI root

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d1cc1147c3. Can the same Rust child insertion and error handling
explain the digest options in slots 56 and 57 and the value option in
slot 32? The [signature tracker](../RE-009-node115-hash-signature-tracker-root/README.md)
and [VTG record](../RE-009-node115-vtg-record-root/README.md) packets
supply the slot attribution and earlier static observations.

## Evidence

[The comparison](census.json) records the six descriptor pairs, parent
call bytes, thunk bytes, object relocations, resolved calls, FDEs and
unwind data. The three record visitors are already compared in the
[root enum packet](../RE-002-node115-elf-root-enums/README.md).
This probe follows their first child through the tag test and both writes.

| Record descriptor | Parent and input | Option FDE, exclusive end | Absent if | Present payload |
|---|---|---|---|---|
| 0x649c970 | 0x534b8a0 +0x20 field | 0x532e3b0..0x532e4e1 | byte == 1 | field +1 |
| 0x649c8a8 | 0x534ba80 +0x20 field | 0x532e4f0..0x532e621 | byte == 1 | field +1 |
| 0x649cad8 | 0x534b990 +0 field | 0x532e630..0x532e761 | low dword == 0x86 | field +0 |

The absent path sets a stack u64 to 1 and uses only child 1. The present
path sets it to 0, visits child 0, and proceeds to child 1 only after
status 4. The node word 0x8000000000000000 returns 1 on both paths.
A missing child returns 2. With exactly one child and present input the
payload visit therefore precedes the missing-index error. Child counts
above two are accepted here. A slot with first word 0x8000000000000001
gets a freshly constructed 24-byte node before the visit.

Both digest paths use different GOT slots for the payload. The pairs
0x150d990 / 0x150d9a0 and 0x41d45f0 / 0x41d4600 jump via 0x64df4f8
and 0x64df5e0 to 0x141a020 and 0x141bb50 respectively. The value path
uses 0x47194f0 and 0x4719570, also paired in descriptor 0x649c858
(size 240, alignment 8). The two index constructor calls use 0x64df560
and the index visit uses 0x64df538, consistent with the u64 descriptor
0x649a6f0. Descriptor 0x649cab0 gives a separate boundary case, the
zero-size VTG key. Its 12-byte visitor 0x4d3f7f0..0x4d3f7fc returns
4 for a leaf and 0 otherwise, without writing anything.

## Implementation and comparison

[visitor.rs](visitor.rs) is a standalone Rust layout probe. It uses
initialized input bytes, an opaque boxed leaf and unresolved Rust calls.
It has no Cargo dependencies. A first attempt shared the index write
after a conditional payload block and compiled to 216 and 227 bytes.
Separate absent and present arms preserve the two child-count checks.
The type names, interpretation as Option and meaning of status codes
are inferences. The byte tests do not establish valid tag domains.

Both builds agree for each complete STT_FUNC, its relocations and its
unwind record. All three option FDEs match 285/305 bytes raw and 285/285
outside five four-byte R_X86_64_GOTPCREL fields. Recomputing those fields
with the object addends and checked slots gives 305/305 on each. Only
the original object bytes are stored. The CIE and CFA instructions match
except for four trailing DW_CFA_nop bytes in the value object. There is
no LSDA. The key matches 12/12 raw, including exact CFA instructions.

The census checks all 30 FDEs of length 305 and all 202 of length 12
starting in [0x4303b90, 0x6400000). Three qualify only after relocation,
five are raw equal and 224 match neither probe at their length. The
four additional 12-byte matches are shape controls with no attribution
here. Register only 0x532e3b0, 0x532e630 and 0x4d3f7f0, 622 bytes total.
The second digest copy and four extra key shapes add no credit.

## Reproduce

Run from the repository root with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0. [offline.log](offline.log) records
the commands, hashes and controls. Only Rust object files are built
by the comparison. No captured executable runs.

```sh
d=research/work-items/RE-009-abci-tracker-option-visitors
python3 -u "$d/verify.py" >work/visitor-replay.log
cmp "$d/offline.log" work/visitor-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked -j 4 --manifest-path src/node115-abci/Cargo.toml --test signature_tracker_root --test vtg_tracker_root
make verify catalogue-check
```

The checker flips each non-relocation byte and each displacement's low
bit separately. Changed displacements pass a masked comparison but fail
slot binding. Rebuilding with either absence tag changed, payload slot
2, or a changed zero-width error code fails comparison. The registration
script uses the overlap checker and routes only the three selected
windows to fp-abci. The index holds the evidence hashes.

No claim of complete helper code, data, vtable or whole-ELF identity.
No acceptance gate changes. Next trace which payload variants in
0x4719570 can reach these child slots with nontrivial nested fields.
