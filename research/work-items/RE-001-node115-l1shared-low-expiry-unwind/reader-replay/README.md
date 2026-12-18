# RE-001 #3914 · Expiry exception metadata at 0x3be8660

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The former shared reader from `f307a2aa4d` and the current reader from
`1075ff88c9` produce identical comparisons on each of two independently
linked probes. The [offline replay](offline.log) records the reader
digests, linked hashes, body deltas and exception-table bytes.

The original unwind packet has the compiled function at 207744.
The second link places it at 207600. Its complete 804-byte body equals
the original RE-010 expiry body. Only the low two displacement bytes at
five call sites differ between the probe layouts. The unchanged instruction
comparison resolves the calls before checking the eight register differences.
Each replay checks both complete text hashes within its build pair and
the exact body and text digest of the applicable layout.

Both layouts retain the two differing exception ranges. Row 1 ends at
offset 620 in the probe and 618 in the node. Row 2 begins at that boundary.
No new window qualifies. The three affected fields and all original
negative controls remain in place.

Run `python3 -B verify.py` from the parent packet directory after fetching
the locked dependencies. Run `python3 -B -m unittest tests.test_l1shared_low_expiry_unwind_115`
from the repository root for both layouts and the corruption checks.

## RE-001 #3914 · Fresh links on f4f914116a

The original verifier rejected the current compiler output as an unknown
expiry body. The old and updated RE-010 readers gave identical results
on all four offline links. In the two roots the caller moved to `0x32b20`
and `0x32ae0`. Only bytes at +439 and +440 or just +440 differ from the
original RE-001 caller. They belong to `swap_remove_full`.

Default replay independently verifies each fresh link against the archived
RE-010 caller, its five resolved operands and the retained `.rela.text`
entries. Both links must agree on all 804 bytes, the start address and the
complete `.text` digest. Only these three observations vary from the
historical report. They are printed for each replay. Prebuilt `--builds`
inputs still require one of the two complete archived profiles.

The [reader comparison and controls](placement.log) preserve all three
differing exception fields. CIE and CFA agreement still does not establish
LSDA identity. No registration or gate change.
