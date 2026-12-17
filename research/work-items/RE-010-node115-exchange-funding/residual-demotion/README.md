# RE-010 #3919 exchange residual lookup converts small trees

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ff1ba1a8e68f3eaa50a2d094b9c6da22884b0867. Offline MIT fixtures.

## Reproduce

From root with cached dependencies, Python, GNU binutils and Rust 1.95.0

    p=research/work-items/RE-010-node115-exchange-funding/residual-demotion
    bash "$p/check.sh" > work/demotion.log
    cmp "$p/offline.log" work/demotion.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: Base FundingPositions::residual always kept tree storage.
MixedFundingLedger now moves the selected tree into an ascending deque
before the debit when total key count is below 32. Unrated and zero-size
entries matter. There are four funded rows per eligible account here.

ELF VA 0x44776fd calls 0x4203d00 after the user pass. Lookup at 0x4203d2e
enters 0x3cd25c0. NEG overflow detects the high-bit sentinel, CMP at
0x3cd25ef tests +24 against 32 unsigned. The taken conversion clears
root and length, calls 0x3db0ea0 at 0x3cd2689, drains via 0x390eca0
and installs capacity, pointer, zero head and length by 0x3cd2700.
[probe.py](probe.py) enables both callees in the parent interpreter,
supplies fresh storage at 0x3db0eea and checks every 72-byte pair
against the pre-conversion ordered snapshot before lookup resumes.
The selected value pointer must now address the new allocation.

Test results: 60/60 batches in debug and release, 648 records. Of 180
accounts, 43 converted (10 at length 13, 16 at 23 and 17 at 31).
14 residual recipients at 32 retained trees. All 123 nonrecipients
retained trees. Threshold mutations to 31 and 33 first diverged in
cases 2 and 7. Three debit mutations also diverged. Initial synthetic
length 12 used a malformed single-child root and failed reading 0x2d1.
Fixtures now use two or three children with 5 to 11 entries each.
13 tests per profile passed. compact-ledger and mixed-ledger replayed
with only the funding_settlement.rs digest line changed.

Runtime logs: [offline.log](offline.log) includes toolchain and hashes,
FDEs, disassembly and parent mixed-ledger rows with three trailing
tree flags in input order. No masks, byte or placement claim or gate.
Allocator shim, successful allocations, release, logging and scheduling
are modeled. The Rust projection preserves logical order and storage
kind without requiring identical capacity or tree shape. No unwind,
promotion or default clearinghouse integration claim. Next follow an
occupied key through a preceding 64-entry miss and tree promotion.
