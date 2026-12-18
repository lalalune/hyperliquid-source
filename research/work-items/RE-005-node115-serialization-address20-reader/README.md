# RE-005 #3929 serialization, fixed 20-byte reader at 0x581fec0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3de0a64c07`. Can independent Rust reproduce the exact input updates,
charge ordering, split loads and result stores of this shared reader?
Three selected functions including both inlined vote readers. No gate change.

## Evidence

[records.json](records.json) contains full instruction bytes, FDE and CIE
addresses, caller instructions, unlinked symbol and comparison results.
All addresses are ELF VAs. The unwind header and FDE at 0xf9c220 agree
on entry 0x581fec0. The FDE ends at 0x581ff4d exclusive, before three
padding bytes. Both direct caller FDEs decode completely. The call at 0x542bfe8
in 0x542bfd0 (702 B) and the call at 0x59d5ebc in 0x59d5ea0 (1654 B)
reach this reader. These are positive xrefs, not an exhaustive census.

The following boundary results are static deductions. The checker reads
the unsigned branches, destinations, width and tags from the captured
instructions. No binary execution or live fixtures are involved.

| Condition | Observed path and effects |
| --- | --- |
| Mode at RSI+0 differs from 1 | 0x581fec6 skips accounting. |
| Count at +32 exceeds u64::MAX minus 20 | 0x581fed2 branches to 0x581ff46 before the count store. Tag 2. |
| Sum exceeds limit at +8 | 0x581fedc has already stored the sum. The unsigned branch at 0x581fee3 returns tag 2 without consuming input. Equality proceeds. |
| Remaining length at +24 is 0 through 19 | 0x581feef computes 20 minus length, returning tag 0 with missing count at result+8. A 19-byte input lacks one byte. Cursor unchanged, any charge retained. |
| At least 20 bytes | 0x581ff00 advances the input pointer by 20 and subtracts 20 from length. Exactly 20 leaves zero. Copies bytes into result+1 through +20 and writes tag 0x12 at +0. |

The stores of RDX to +8 on tag 2 do not establish a meaningful error
payload. The names Address, Octet, limit and short-read error are
interpretations of this layout. Native type names are unknown.

## Implementation and comparison

[address.rs](address.rs) supplies an independent slice reader and
fixed-width Decode implementation against the existing MIT
[codec model](../RE-005-node115-serialization-addr20-u64-decode/harness/bincode-fork/src/lib.rs).
It advances the slice before copying, then maps the array into transparent
octets. This reproduces the 4+2+1, 8, 4+1 byte access pattern. It does
not establish that the original source used an octet wrapper.

Two clean builds give the same [object bodies](bodies.bin) and unwind data.
For the standalone reader **141/141 raw bytes equal**, no relocations, masks, helpers, calls, external
data or vtables in the compiled body. The zR CIE and linked CFA program
agree. No LSDA. Exactly one target FDE of this size has the body.
Copying before advancing gives 142 bytes. Keeping the plain array gives
128 bytes. A bit flip at each of the 141 offsets is detected separately.
The [offline log](offline.log) includes hashes of both negatives.

## Vote callbacks

The same build instantiates a tuple decoder twice. Both inline the address
read and then call one suffix decoder. Each callback covers a distinct,
complete FDE and has one R_X86_64_PLT32 relocation at +0xad with addend
-4. The call instruction starts at +0xac. No operand placement is used.

| Callback extent | Raw | Outside PLT32 | Suffix call | Vector reader |
| --- | --- | --- | --- | --- |
| 0x5820c70..0x5820e45 | 465/469 | 465/465 | 0x542c290 | 0x58258f0 |
| 0x5820e50..0x582101f | 459/463 | 459/459 | 0x542efe0 | 0x5825e60 |

The timeout path loads the first address into RDX at 0x5969029 and
calls the vector decoder at 0x5969038. The QC path does so at 0x4de647d
and 0x4de6489 respectively. The checker decodes these instructions,
binds each compiled suffix symbol to the corresponding direct call,
and verifies that each comparison matches only one same-size FDE.
All three zR CIEs and CFA programs match and none has LSDA. The
only masked bytes are those two four-byte call fields. Mutating the
first or last byte breaks each comparison. A displacement mutation
survives the mask but violates the zero unlinked operand requirement.

The inferred suffixes contain two four-word arrays and one byte with
an extra leading u64 for the timeout. See the prior
[charge and stride analysis](../RE-005-node115-clientblocks-metered-composition/README.md).
The harness models the suffix interfaces. Their compiled bodies are
unmatched. There are no other helper, vtable or external data references
in the callback bodies. Reversing cursor and copy order gives both
correct lengths with differing bytes. Plain arrays yield 427 and 429 B.

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 (59807616e). The checker invokes rustc directly, edition
2021, opt-level 3, checked arithmetic, v0 symbols, embedded bitcode for
the model rlib and PIE with 16 CGUs for the object. No Cargo graph.
Builds occur under work/. The probe is never linked or run.

```sh
p=research/work-items/RE-005-node115-serialization-address20-reader
python3 -B "$p/rebuild.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_address20_reader_115
```

Generate retained evidence with `--write --controls`. Register with
`python3 -B "$p/rebuild.py" --register` and `make catalogue`.

## Gaps

No credit for callers, suffixes, full serialization coverage or whole-ELF
layout. Next resolve the limb result branches in the 617-byte 0x542c290
and 482-byte 0x542efe0 suffixes.
