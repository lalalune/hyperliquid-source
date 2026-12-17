# RE-005 | BlockParent and the optional quorum

Serialization fork, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4b5cf70b45d816c037f12897dc2823eba8bea020.

## Evidence

Change types: non-ui
Proof of change: The fork stopped at individual certificates. BlockParentWire
in src/bincode-fork/src/de.rs now dispatches both and qualifies the timeout
option error without changing generic option diagnostics. Substituting
Option::<QuorumWire>::decode(decoder)? for the named option read gives
before.log's wrong type name on byte 2.
Test results: 36 tests passed per profile including all 254 invalid option
bytes, a high-bit parent, nonminimal zero and independent inner/extra fields.
Runtime logs: before.log, after.log, static.log and compare.log. No capture ran.

## Observations and interpretation

static.log includes complete ELF VA FDE disassemblies of the header,
u32 reader and optional QC, plus caller xrefs at 0x4fb77ff and 0x4fbb0af.
The header calls 0x5821150 at 0x59d5f80, compares eax to one then
zero and calls 0x5968d20 for zero. One reaches 0x5968f10 then the
0x4e05180 call at 0x59d6275. Other values reach 0x59d6127 with
BlockParent (11 bytes at 0x938666), range data 0x451270 and error 5.
The option helper increments the bounded charge before checking input,
consumes one byte at 0x4e051ca, skips on zero and reads another QC
at 0x4e051f6 on one. Invalid bytes reach 0x4e05256 with error 5,
the 48 bytes at 0x917451 and the same range. These bind the Rust
UnexpectedVariant fields. See certificate-vote-limits for child evidence.

## Reproduce from repository root

    p=research/work-items/RE-005-node115-bincode-fork-codec/block-parent-tags
    bash "$p/static.sh"
    bash "$p/compare.sh"
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --release

Tool versions and lock digest in static.log. Paths redacted. compare.rs
checks the independent client parser on nonminimal parent inputs with
limits 113 through 500, including truncations and a populated extra QC.
The prefix costs 8+65+20+8+8+4. The harness reads the known empty proof
and attachment count after success to include their 1+8 claims. Omitting
these in an initial comparison caused a status mismatch at limit 197 on
the direct quorum. With aligned boundaries all 310012 cases matched
on success/failure, cursor and charge. Neither complete error payloads
nor allocation, native layout, cleanup or binary identity are compared.
No masks, registration or gate requested. Next bind timestamp errors
before this parent branch.
