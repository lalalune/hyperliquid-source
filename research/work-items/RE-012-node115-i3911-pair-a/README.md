# RE-012 #3911 · ABCI greeting result cleanup at 0x26aa030

Transport, Linux x86-64 node #115 only. Static ELF VAs, exclusive ends.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial checkout `ba795cb0008e1b81050d2b19c43dc3b44dfcd76b`. The shared checkout
advanced during analysis. Final source, registry and validation reference
`c46f43fc0e5afb0a7209083e0039c82aabd73194`.

The [ABCI decode packet](../RE-012-node115-transport-abci-decode/README.md)
identified this cleanup but its compiled version called a separate payload
destructor. The registry covers the value-only drop at 0x26b1a50. No window
overlaps the result drop in the final 902 registry files. Can Rust inline
the payload dispatch and retain both out-of-line tail exits?

## Evidence

Change types: non-ui

Proof of change: [probe.rs](probe.rs) gives one complete 267-byte compiler
function for [0x26aa030, 0x26aa13b), file offset 0x26a9030. The ELF FDE at
.eh_frame+0x99b1c, incoming call, full instruction decode and STT_FUNC agree
on the comparison range. [Unplaced](rebuilt.hex) agreement is 251/267 raw
and 247/247 outside the five four-byte compiler RELA fields. One
relocation-qualified body, zero raw-equal and zero unmatched before
placement. [Placed](placed.hex) agreement is 267/267 without masking.

Test results: [Validation log](validation.log) records the exact offline
replay, tool versions, two identical post-ThinLTO objects, registry
check, rustfmt and controls. The coordinator owns repository-wide checks.

Runtime logs: [Offline records](records.json) preserve both frame records,
the CIE, caller and exit bytes, relocation symbols, target bytes, hashes
and both source controls. No captured or rebuilt executable ran.

## Observations

0x2b688b4 calls 0x26fe940. Its cleanup at 0x26ff1d4 passes rsp+0xf8 to
0x26aa030 at 0x26ff1dc, then jumps to the resume path at 0x26ff1f7.
The adjacent call at 0x26ff1c4 goes to 0x26b1a50.

The result drop tests word zero against 0x8000000000000005. Equality
selects a byte at +8. Tags below 15 and tag 16 return. Tag 15 takes the
word at +24 to the I/O exit. The owned string branch skips a zero
capacity at +16. Other negative first words return. For a nonnegative
first word the code releases the byte buffer if allocated, then dispatches
at +24. Two vector capacities scale by 72, the fixed allocation uses
0x1830, and the map exit passes the address at +24.

## Implementation and comparison

The compile-only MIT probe adapts the ownership layout in
[connections.rs](../RE-012-node115-node-runtime-rejection-task/probe/node/src/connections.rs)
and the sized allocator ABI in [decode cleanups](../RE-012-i3911-decode-cleanups/probe.rs).
It uses the repository's [DecodeError](../../../src/bincode-fork/src/error.rs)
and Rust's drop glue for a 160-byte Result. Only Rust's sysroot is required
beyond those sources. No Cargo build or link step. The extra roots model
other uses of the same destructors. Their spelling and the aggregate field
types are inferences.

Each placement uses the compiler symbol and a separate sibling instruction
as a witness. The verifier encodes signed little-endian
`referent + addend - (0x26aa030 + offset)` with addend -4. No displacement
comes from the compared body. Offsets are decimal.

| Offsets | Compiler field | Witness VA | Referent VA |
| --- | --- | --- | --- |
| 101, 189, 247 | GOTPCREL sized free | 0x26b1a68 and 0x26a97d3 | 0x64df4a0, RELATIVE to 0x635de30 |
| 154 | PLT32 pair drop | 0x26b1aa2 | 0x26b7430 |
| 263 | PLT32 I/O representation drop | 0x26a97dd | 0x26ae520 |

The CIE matches byte for byte. FDE length, range and complete CFA program
match after excluding only the CIE back-reference and initial PC at
FDE offsets 4..12. Both references are checked separately. This zR frame
has no LSDA.

## Reproduce

From the repository root with Rust 1.95.0, Python 3.10+ and Capstone 5,
GNU readelf and installed Linux x86-64 sysroot. The verifier uses one
codegen unit and one LLVM thread. Temporary builds stay in
`work/i3911-pair-a/`. The optional `--registry` check tests the unregistered
baseline and reads one registry file at a time. Omit it after registration.

~~~sh
p=research/work-items/RE-012-node115-i3911-pair-a
sha256sum artifacts/node/115/hl-node src/bincode-fork/src/error.rs
rustfmt +1.95.0 --edition 2021 --config skip_children=true --check "$p/probe.rs"
python3 -B "$p/verify.py" --registry
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Results and limitations

Omitting Kind5 changes only byte +20 from 6 to 5 in the niche computation.
Omitting the tree drop root gives 311 bytes and separate row drops. Both
control bodies are retained in full. The placed comparison rejects a
one-bit flip at each of 267 positions, all five individually misdirected
operands and a one-byte truncation.

Local pair and I/O helper sizes are 148 vs 264 and 170 vs 206 respectively.
The allocator is an external contract. Sibling evidence binds these roles
for this window only. No transitive helper, original type, wire behavior,
whole ELF, component ownership or gate claim. This is compiler-generated
drop glue reached from transport. No registry or progress edits. Next
isolate the second map's inlined tree iterator at 0x26b7479 in the same
build while retaining this result drop.
