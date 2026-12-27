# RE-002 · #11364 #3917 · Unwind records for UserUsd and UserNonce

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [bridge scope candidates](../RE-001-node115-identity-gate-scopes/missing.tsv)
include three serializers. On `25c72939dd`, `tools/unwind_registry.py`
already imports the pretty writer at `0x44d46b0` from
[workspace unwinds](../RE-002-i11364-elf-layout-data-w4-workspace-unwinds/records.tsv).
Only the two six-unit writers lacked verdicts. No owner or gate change.

## Observations

Both 402-byte functions at ELF VAs `0x5afcc70` and `0x5afd6b0` have the same
unwind program. Each compiler FDE is 60 bytes with 44 bytes after the header.
The 24-byte CIE, range and full call frame program compare equal under
`tools/unwind_compare_115.py`. Neither has a personality or LSDA. The two
records share the canonical digest `57cb4856aa9e197b`. This is a comparison
of parsed records. It does not establish the order or location of the
records in a linked ELF.

[verify.py](verify.py) takes each FDE from its compiler section and offset
via the initial-location relocation. It checks the mangled symbol prefix
as well as the entire unplaced compiler section and relocation spans.
Body bytes alone are ambiguous in this build. It compares against the
[original unit sweep](../RE-001-node115-unit-sweep/README.md) and the
authenticated capture, independently of the later code placement.
[frames.json](frames.json) stores the compiler records. Changing each CFA
byte in turn must give a difference in exactly that field (88 controls).
The original address fields in the code still require separate placement
evidence. Nothing from the capture is executed.

## Reproduction

Run [the six-unit builds](../RE-001-i3917-bridge-row-placement/README.md#offline-reproduction)
with rustc 1.95.0 and use the two fresh Cargo output directories. Both
builds reproduced the archived frames and [ledger](results.tsv) with
Python 3.12.3. Without `--objects` the command replays the archived records.

```sh
f=research/work-items/RE-002-i11364-unwind-sweep-bridge-rows
python3 -B "$f/verify.py"
python3 -B "$f/verify.py" --objects work/bridge-row-1/release/deps
python3 -B "$f/verify.py" --objects work/bridge-row-2/release/deps
sha256sum -c "$f/MANIFEST.sha256"
```
