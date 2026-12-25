# RE-005-node115-i3907-pair-b · Two exact decoder unwind programs

**Serialization fork, #3907, partial static result.** Can rustc emit the
entire #115 frame programs for the BlockWire and Bundle decoders without
discarding any trailing DW_CFA_nop bytes? **Yes for both.** Each original
88-byte frame description entry (FDE) becomes 84 bytes with a single change
to the surrounding Rust harness. The unlinked decoder bodies stay identical.

Target is Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial checkout `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07` moved to
`fb4f397ddf1f5141c760ade4036d4f99407dc2b3` during shared work. Both recorded
runs used the latter. The focused source and registry diff was empty.
Local `origin/main` at `4777e4091375cc1917d6a0fa6e9704853f30d3d7` also lists
both as `padding` in the [unwind comparison](../RE-005-node115-serialization-unwind-records/results.tsv).
The [codec replay](../RE-005-i3907-codec-unwind-replay/frames.tsv) reported
four extra object no-ops for each. The current progress table counts 192
first-party windows and 101,429 code bytes. Neither count changes here.

## Evidence

Change types: non-ui

Test results: Two offline runs of [verify.py](verify.py) reproduced identical
[records.json](records.json), including four object hashes, source hashes,
raw text, RELAs, frame bytes, exception sections, comparisons and controls.
Both old builds failed the strict FDE length check. All 26 separate one-bit
mutations were rejected at their expected checks.

Proof of change: The two probe builds match 126/126 call-frame program bytes
directly and 168/168 complete FDE bytes with the recorded placement. The
comparison keeps the final alignment bytes in both FDEs and exception sections.

Runtime logs: [offline.log](offline.log) records the commands, builds, digest,
results, incoming references, personality relocation and cleanup disassembly.
No captured program or generated probe was run. The coordinator owns the
repository-wide make checks. No network or live PR queries were used.

All addresses below are ELF virtual addresses, with exclusive code ends.
The names come from the matched Rust probes. The verifier searches the
signed data-relative table in `.eh_frame_hdr`, checks the exact index pair
and validates the indexed FDE range against the registry and compiler text.

| Probe | Code interval | Incoming instruction | Header pair | FDE | Exception section |
| --- | --- | --- | --- | --- | --- |
| [BlockWire](../RE-005-node115-serialization-proof-block/block.rs) | 0x282daa0..0x282de88 | call 0x27073ff | 0xbdb00c | 0x114f820 | 0x23e22c |
| [Bundle](../RE-005-node115-serialization-signed-bundle/bundle.rs) | 0x5b56660..0x5b5694c | lea into RDX at 0x4e05081 | 0xc886c4 | 0x13be61c | 0x3f70c0 |

The latter address is passed to 0x5824570 at 0x4e0508d. Cleanup at
0x282de6a and 0x5b5692e calls 0x2783d20 and 0x5b10cf0 respectively.
Both tails call 0x63f0a50 and have a separate indirect call through
0x64df4c0. The exception sections agree for all 40 bytes each, including
the [previously decoded](../RE-005-i3907-codec-unwind-replay/call-sites.tsv)
37-byte records with an empty exception specification and three alignment
bytes. These are checks on the new objects. The routing was known earlier.

## Implementation and comparison

The two original MIT probes use the [fork generator](../RE-005-node115-serialization-rpc-response/rebuild.py),
the vote-triples tuple, and Wave 6 allocator and Signed models. The BlockWire
recipe retains its inline(always) Signed override. The only variant change
adds a non-inlined capacity accessor in client_block and retains its address
in main with black_box. It has no call from either decoder. The verifier
checks its separate 20-byte FDE through the relocation to the four-byte
accessor. It also compares every other byte preceding the decoder FDE in
the two object frame sections.

| Decoder | Baseline → probe FDE offsets in object | End offset | Raw text equal | Outside RELA fields | Placed text |
| --- | --- | --- | --- | --- | --- |
| BlockWire | 0x170 → 0x184 | 0x1c8 → 0x1d8 | 948/1000 | 944/944 | 1000/1000 |
| Bundle | 0x150 → 0x164 | 0x1a8 → 0x1b8 | 712/748 | 708/708 | 748/748 |

Both decoder FDEs remain last. The new start is 4 modulo 8, so 84 bytes
end on an eight-byte boundary. The baseline has a length word of 0x54
and four extra terminal zeros. The new length word is 0x50. All intervening
object bytes agree. This supports an alignment explanation for these builds.
It does not identify the original neighboring functions.

Each unplaced probe FDE matches 73/84 bytes. Its CIE matches 28/32 bytes
of the shared zPLR record at 0x103d604. The verifier checks the object CIE
distance first, then calculates the linked back-distance at FDE+4. It
evaluates R_X86_64_PC32 with zero addends at FDE+8 (text), FDE+17 (exception
section) and CIE+19 (personality slot). The object slot has an R_X86_64_64
reference to rust_eh_personality. The target slot at 0x64efa28 has
R_X86_64_RELATIVE addend 0x5cad7b0. The placed shared CIE matches 32/32.
No metadata bytes are masked, truncated or appended.

For code binding, 14 and 10 four-byte PC32, PLT32 or GOTPCREL fields use
the earlier comparison destinations and addend −4. Compiler-local .llvm
suffixes are ignored only for symbol-name comparison. All original field
bytes must be zero. The complete placed text must match. This is a
conditional placement calculation using known VAs, without a new link.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.14.10 and
installed rustc 1.95.0 (59807616e, LLVM 22.1.2). The verifier serializes
rustc calls on one CPU. It uses edition 2021 (allocator 2024), opt-level 3,
checked overflow, v0 names, one-unit embedded-bitcode rlibs and ThinLTO
object emission with the original 4 and 16 consumer codegen units.
Direct rustc only, no Cargo graph or lockfile. Temporary builds stay under
`work/i3907-pair-b/`. The log includes the first capture with `--emit`.

```sh
p=research/work-items/RE-005-node115-i3907-pair-b
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Two selected FDEs only. No new code window, registry edit or acceptance
gate is requested. Separate harnesses retain the earlier header and quorum
ABI models. Original build layout, helper implementations, integrated
linking, runtime behavior and component identity remain open. Next test
whether the header reader at 0x2cdc130 can retain its 1,697-byte body
and lose its four excess terminal no-ops in the same build.
