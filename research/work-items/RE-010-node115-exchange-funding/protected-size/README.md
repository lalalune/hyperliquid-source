# RE-010 #3919 exchange protected size accounting

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Initial source base 370757a4916274a7f2f72c9451e5b9c3ab69f65e.

## Reproduce

From the root with cached locked dependencies

    d=research/work-items/RE-010-node115-exchange-funding/protected-size
    bash "$d/check.sh" > work/size.log
    cmp work/size.log "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Use this packet with argument before on the initial base for before.log.
Only the offline Rust harness and static evaluator run. The harness borrows
the margin test constructors. Logs include the tool versions and input hashes.

## Evidence

Change types: non-ui

Proof of change: At ELF VA 0x447e41a the protected caller passes the
size store. At 0x4201b38 and 0x4201c7a the occupied path reads the same
signed position size before and after conversion. Both the unchanged
and isolated-above-20 paths reach 0x4201c95. The helper at 0x4206f70
resolves the total before checking the first magnitude. The failure edge
to 0x42070df retains prior balance and terms writes and precludes 0x44831a0.
Rust represents this stop by InvalidState. With equal valid sizes the
subtract and add still saturate separately. See RE-004-node115-quantity-bookkeeping
for the helper analysis. The second replay follows insertion through
0x454ccc0 and 0x456d4a0 into the last slot of an empty five-slot buffer.

Test results: before.log has 20/40 mismatches in each build including
five missing failures and fifteen lower-bound discrepancies. offline.log
has 40/40 matches per build plus a repeat with the total absent (fourth
input ignored, repeated cases). Both profiles pass 18 focused tests.
Five byte mutations in the static evaluator changed outputs. Input columns
are mode, leverage, size and total. Outputs are stop, total, mode, leverage,
table, cross balance, secondary leverage and aggregate.

Runtime logs: offline.log includes raw instructions, FDE bounds, controls
and SHA-256 comparisons. Baseline make doctor and make verify passed.
catalogue-check reported stale README.md. Shared catalogue left alone.
The evaluator starts at 0x42019b0 with synthetic user and leverage 20 as in
protected-block. Negative totals are boundary controls. Memory and logging
helpers remain modeled. No unwind, machine-code comparison, masks, gate
or registration claimed. Next check a secondary user supplied by funding
alone during a protected change.
