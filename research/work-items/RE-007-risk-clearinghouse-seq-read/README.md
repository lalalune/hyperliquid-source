# RE-007 #3916 · Clearinghouse sequence fields 14 and 17

Risk allocation, Linux x86-64 node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `b70a65e1be26622c259ce83e467304d20b36b4ad` plus the
[margin pair build](../RE-007-risk-margin-pair/verify.py). The
[risk inventory](../RE-007-node115-risk-function-inventory/inventory.tsv)
had four leads with one risk caller apiece. Can the caller diagnostics
pin the fields, and do compiled sequence readers reproduce these leads?

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) records the baseline, two clean builds and 34 rejected corruptions. The input ELF was read only.
- Proof of change: [records.json](records.json) gives hashes, symbols, target edges, RELAs, CFI and all differing offsets. [seed.rs](seed.rs) instantiates the two Rust specializations.
- Runtime logs: [offline.log](offline.log) contains full target and unlinked object bytes, file offsets, type strings, caller sites and comparison results.

From the repository root on Linux x86-64, Python 3.12, pyelftools 0.33,
Capstone 5.0.7, GNU readelf 2.42 and rustc 1.95.0 (LLVM 22.1.2):

```sh
D=research/work-items/RE-007-risk-clearinghouse-seq-read
python3 -B "$D/verify.py" --baseline
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/register.py"
make verify catalogue-check
```

The verifier uses the locked `src/node115-risk-margin-table-serde`
manifest and its vendored dependencies in fresh directories under
`work/`. It replaces the probe binary source with the seed. The baseline
emits neither standalone specialization. In a temporary copy of
rmp-serde 1.3.0, changing only the SeqAccess implementation's
`next_element_seed` hint from inline to inline(never) emits both.
The log gives the exact offline Cargo invocation and RUSTFLAGS. Release
uses opt-level 3, overflow checks, 16 CGUs and ThinLTO. The linker is
disabled. The hint is an experiment, with original inline policy unknown.

## Observations

Both parent FDEs load the expectation `struct Clearinghouse with 19 elements`.
The table gives each complete reader FDE, the call inside its parent, the
branch destination that loads the missing index into ESI, and the decoder
called both by this reader and elsewhere in the parent.

| Reader [start, end) | Parent / call | Missing block / index | Decoder / parallel call |
|---|---|---|---|
| 0x18bbbc0..0x18bbc40 | 0x1beb080 / 0x1bef432 | 0x1befd27 / 14 | 0x1932410 / 0x1bebbe5 |
| 0x30443e0..0x3044460 | 0x3274e70 / 0x32793e1 | 0x3279cdc / 14 | 0x30546c0 / 0x3275540 |
| 0x18b87f0..0x18b888d | 0x1beb080 / 0x1bef830 | 0x1befd4c / 17 | 0x17b9270 / 0x1bec12a |
| 0x30413e0..0x304147d | 0x3274e70 / 0x32797e2 | 0x3279d01 / 17 | 0x2f3ccf0 / 0x3275aa7 |

Each missing branch passes the same parent expectation. Rechecking the
[serializer and matcher](../RE-008-clearinghouse-fields-115/README.md)
on the ELF gives `usdc_ntl_scale` at index 14 (+0x4e0) and `moh` at
17 (+0x378). These field assignments infer sequence order from the
diagnostics and the matching order of all 19 serializer and matcher entries.

Both readers test the u32 at RSI+8 before decrementing it. Zero skips
the decoder. The shorter reader returns tag 9 and presence 0 in this case.
For a nonempty sequence the decoder references the two-element
`UsdcNtlScaleSerde` expectation. Tag 9 yields presence 1 and a scalar
copied by MOVSD from stack +8 to output +16. Other tags propagate the
error. The longer reader writes 0x8000000000000001 on exhaustion.
It translates this same value from the decoder into 0x8000000000000002
and copies 32 error bytes. Otherwise it keeps the first word and copies
32 bytes plus a 264-byte tail. The 304-byte result fits the interval
between the serializer's +0x378 and +0x4a8 fields.

The enum decoder at 0x17b9270 calls visitors 0x1c31270 and 0x1a568d0.
The decoder at 0x2f3ccf0 calls 0x33900c0 and 0x30fef80. The verifier
follows their LEAs and RELATIVE records to the struct variant diagnostics
for `MainOrHip3::Hip3` (six elements) and `MainOrHip3::Main` (four),
respectively in each pair. Together with index 17 these identify the
enum behind `moh`. The seed uses a smaller test schema to isolate the
reader's layout dependence.

## Comparison and limits

Four disjoint FDEs, zero raw-equal, four relocation-qualified, zero
unmatched. The two 128-byte copies each match 125 raw and 124/124
outside PLT32 +29. Both 157-byte copies match 149 raw and 149/149
outside PLT32 +46 and GOTPCREL +120. All six fields are four bytes,
addend −4. The verifier resolves the direct calls above and the indirect
calls through GLOB_DAT slot 0x64df508 for memcpy. It rejects retargeting
each operand, a shortened extent, missing field, wrong addend, wrong
decoder symbol and three non-operand flips per reader.

The four windows share **two** object bodies (285 unique source bytes).
The 570 distinct target bytes are vendored dependency comparisons only.
The verifier uses .rela.eh_frame to select the source FDE even when two
157-byte functions share a section-relative PC of zero. All 11 or 9
decoded CFI rows agree per instance. No target reader has an LSDA.
Raw unwind encodings, final link placement, the implementation of memcpy
and parent identities remain open.

The seed models a projection and an enum with compatible layout. Neither
the second tuple member's type nor the enum payloads' field types
are established. Decoder bodies differ in extent (2,197 vs 2,378 bytes
for the tuple, 536 vs 661 and 686 for the enum). No claim of their
identity, full wire compatibility, vtable closure or gate change. Next
trace the variant visitors' field reads to replace the layout probe.
