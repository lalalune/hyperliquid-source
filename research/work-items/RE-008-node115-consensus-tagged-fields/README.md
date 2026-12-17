# RE-008 · What do the N and Q serializers write?

Component consensus, Linux x86-64 node #115. The only target is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` includes local RE-008
changes through the [number and hex comparisons](../RE-008-node115-consensus-number-fields/README.md).
All addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: [Offline checks](validation.txt) record the two builds,
11 tests per build, target comparisons, negative controls and the results
of resuming the interrupted test inventory. The runs used Linux x86-64.
No captured node, private keys, chain operations or networking were used.

Proof of change: [records.json](records.json) binds 30 references in the
[original snapshot](../RE-008-node115-consensus-signing-bindings/README.md)
to 16 whole FDEs and the complete Rust STT_FUNC sections in [bodies.bin](bodies.bin).
The table below separates the tested tags and payload addresses from the
inferred Rust types in [tags.rs](tags.rs). Repeated sections share storage.

Runtime logs: [validation.txt](validation.txt) includes commands, identities,
build outcomes and failures. To repeat the comparison with cached dependencies,
run `python3 -B research/work-items/RE-008-node115-consensus-tagged-fields/rebuild.py`
from the repository root. The script compiles and runs only the local tests.

| Observed test for N | Q action | Target starts |
| --- | --- | --- |
| byte 1 | emit null | 0x289a2c0, 0x3677c40, 0x5365a00 |
| byte 1 | fixed 32-byte hex | 0x2899ab0, 0x289a6c0, 0x3676c40, 0x53655e0 |
| u32 1 | pass payload at +8 | 0x28996c0, 0x2899ed0, 0x3677060, 0x3677450, 0x5364a00, 0x5364df0 |
| u32 134 | pass payload at +0 | 0x28992c0, 0x3677840, 0x53651e0 |

N writes a standalone JSON string. Q opens a single-field pretty object.
The digest branches reach 0x2630fd0, 0x3ee7590 and 0x4e1c140. The verifier
checks the call sites and the corresponding callee source digests against
the preceding comparison. For the nine other payload calls, only the target
address, target body digest and forwarding behavior are bound. The two test
payload serializers are substitutes. The endpoint enum models the observed
134 niche and does not establish the set of valid inner values, the names
of the variants or the application types. [Cases](cases.rs) cover all byte
values in the digest, leading zeros, null, both adapters and parent indentation.

## Compiled code and data

The offline build uses the preceding Cargo lock, serde 1.0.229,
serde_json 1.0.154 and impl-serde 0.4.0. The comparison uses rustc 1.95.0,
opt-level 3, checked arithmetic, PIE, 16 codegen units and LLVM inlinehint
threshold 400. A single-unit trial gave 1003, 1007 and 1126 bytes for the
aligned, unit and digest writers and failed the extent check. These options
describe this experiment. Original build provenance remains open.

The measurements are 15,058 raw equal bytes out of 16,311. The only masked
fields are the 346 four-byte ELF object RELAs (PC32, PLT32 or GOTPCREL,
addend -4). All 14,927 other bytes agree. The [verifier](rebuild.py) decodes
each call or RIP-relative operand, checks the associated symbol and target
and applies the signed displacement at the observed layout. This reproduces
16,311 bytes. Mutating any displacement survives the mask and fails the
fixed-layout check. Changing the tag fails even with the mask.

Three copies of each of the two variant strings are read from .rodata.
The memcpy import at 0x64df508 has relocation kind 6, dynamic symbol 7.
Overflow slots at 0x64df520 and 0x64df848 resolve to 0x1681da0 and 0x1681e40.
The three pairs of 24-byte Location records point to serde_json src/ser.rs
at 0x449ad3 and encode lines 2022 and 2032, column 9. Both the object pointer
relocations and target RELATIVE addends are checked, including corruption
of each path pointer. The raw report keeps the local ThinLTO symbol suffix.
An isolated Cargo home changed only the decimal suffix on local string
escaping symbols. Report comparison permits that suffix variation after
the symbol definitions, bytes and all destinations have been verified.

## Registry and verification blockers

The RE-008 registry checks failed when the Wave 20 suffix was displaced.
The new dependency entries precede that suffix. Its 8,489 entries retain
their order. The peer scanners also treated independent comparison results
as competing intervals. In five scanner families 18 comparisons referred
to identical registered extents. For example the 1,666-byte attempt at
0x4efc300 cannot own the 1,296-byte target, and the second 86-byte source
at 0x5cf2ff0 has the same digest as the registered one. The collections
check encountered a second format at 0x2463400 with 960 source bytes,
968 target bytes and 822 differing positions in the shared prefix.

The existing scans could only reserve or reject these ranges. The narrow
[peer check](../../../tools/peer_comparisons.py) verifies the target,
exact owned bounds and digest before recognizing an explicit failed
comparison or the same positive source. Collections checks both raw hashes
and sizes for its unmasked negative format. Tests exercise competing claims,
inconsistent sizes, missing evidence and changed hashes. Registry interval
checks and all original comparisons remain in force. No duplicate is counted.

These 16 library comparisons bring the frozen direct helper sample to
260 of 300 FDEs and 86,841 of 121,063 bytes. The 40 remaining addresses
are in the report. No first-party coverage, whole-module gate, runtime
behavior, original build configuration or whole-ELF equivalence is inferred.
