# RE-010 #3920 DEX clearinghouse admission

Component dex-registry. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference cb9a79f1d4f819f4add9bdaf461f7b18af00238a.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log). From repository root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/asset-admission/replay.sh`.
The log includes toolchain, source digests, ELF VAs, raw disassembly,
FDE limits and slot bindings. Only independent Rust runs.

Proof of change: The reference has no check_asset (E0599). The new
src/dex-registry/src/registry/admission.rs implements the
[rule sequence](../../RE-007-node115-asset-registration-caller-name-rules/README.md)
and [lookup](../../RE-007-node115-asset-name-lookup/README.md).
Specifically 0x38b3fa9 saves the parameter pointer in R15. Both selected
state paths preserve it through 0x38b405f, assuming SysV callee saves.
0x447d800 returns that token alongside zero. The other bypass returns
suffix length alongside zero. The mapped path returns one and the first
matching Main row ID, including ID zero. The caller supplies the text
displayed from +0x4a0. The colon follows the formatting template at
0x434aac. Input names assume valid UTF-8. Unsupported table indices
and overflow panics have separate checked errors without wire tags.

Test results: Debug and optimized check.rs output agrees, 17 crate
tests and two doctests pass in debug. Four limits from ELF offset
0x4575a0 are exercised at N-1 and N with conflicting errors. All 128
ASCII values at each of nine positions agree with both sign-extended
range tests extracted at VA minus 0x1000 (1152 comparisons). Replacing
AND with OR changes 36 code points. Additional controls include valid
multibyte text, malformed prefix, 100/101 bytes, 9999/10000 rows,
first duplicate, empty lookup despite impossible PDI and both overflow
edges. The count and scan constants are binary inputs. Other expected
paths are manual readings of the branches.

No allocator, diagnostic storage, unwind, full compiled comparison,
normalization, registration or gate claim. Next bind the same record
to admission and metadata and follow its ID into the override map.
