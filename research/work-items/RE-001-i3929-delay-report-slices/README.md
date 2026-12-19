# RE-001 #3929 · Two-slice length in the delay report

Static Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. The pinned source is the linked Rust
1.95.0 ThinLTO report section at 0x53ce0 from family.sequence in
RE-012-i3911-writer-drain/unified/records.json. See the earlier
build.py and check.py for its build and relocation provenance.
Retain the original displacements. Resolve all 25 source operands
at the linked address and all 25 target operands at 0x4776230.

## What length does collect_seq receive?

On the tag-two path, the registered report frame at 0x47744e0 scales
three indices by three and then by sixteen. It adds the base to get
the first start, first end and wrapped end. The wrapped start is the
base itself. The argument at 0x477462f points to stack +32.

| Frame stack slot | Iterator field | Received register |
|---|---|---|
| +40 | +8 | R15 |
| +48 | +16 | R13 |
| +56 | +24 | R12 |
| +64 | +32 | RAX |

For each span the callee shifts right by four and multiplies by the
inverse of three modulo 2^64. It adds the two counts at 0x477628b.
Both cursor paths step by 48 and form the second field at +24.
The model checks all 4,225 pairs of lengths from 0 through 64 and
rejects 24 and 96 as single-row widths. This addresses length on the
two-slice path only. It makes no claim about original field types.

The complete 0x4776230..0x4776ddc interval has 2,892/2,988 raw and
2,888/2,888 stable bytes equal. Verify the two text calls, payload,
fourteen reserve calls and four diagnostic pairs. Every one-bit edit
at each byte must change a stable byte or a destination. No new
caller, payload, data or placement credit. No captured code ran.

From the checkout root with the pinned index and Capstone

    a=research/work-items/RE-001-i3929-delay-report-slices
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_delay_report_slices_115
    python3 tools/byte_window_overlaps.py

Initial registration used verify.py --emit followed by make catalogue.
