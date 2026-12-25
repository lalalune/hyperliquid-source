# RE-008 #3928 signer rejection unwind records

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2bd98a268642865c6ccda5cd5cdc7fa1306d5541. MIT, static offline only.
The RE-002-i11364-staking-unwind-115 inventory marks 0x36c8430 bulk-open.
The sibling archive comparisons reached the two local destructors but
left exception metadata open. This checks that same Rust compilation.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, GNU ar 2.42, Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. From the repository root run

```bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$p/signer-error-dispatch/replay.sh"
d=$p/signer-unwind
python3 -B "$d/check.py" >work/i3928/unwind.log
cmp "$d/offline.log" work/i3928/unwind.log
sha256sum -c "$d/MANIFEST.sha256"
```

Measured with --reuse-deps as described in signer-error-dispatch, same
Cargo.lock and ThinLTO threshold 160. Both static archives SHA-256
7fe283517b74834dc7506410bdce52c37e5a0fd3e9b5dc97fbec2a4b47dbeea7.
The replay requires the two prior full text comparison logs to reproduce.

Proof of change: offline.log records object offsets and ELF VAs. Each
.eh_frame PC32 relocation selects the exact function symbol, with its
range checked against the indexed target FDE. Five FDEs agree after
recomputing the CIE distance, PC and any LSDA pointer. None raw equal.
The iterator at 0x37c5530 has a 44-byte object record versus 40 in the
node. Only the comparison of instructions disregards four trailing
DW_CFA_nop and adjusts the length. Placement alone fails for this row.
Of two distinct CIEs, zR matches raw and zPLR agrees after resolving the
indirect personality field. The object DW.ref names rust_eh_personality.
The target slot points to 0x5cad7b0, whose identity is inferred here.

All four exception tables (92 bytes including section padding) match
raw. All 13 half-open intervals and six nonzero cleanup destinations land
on decoded boundaries, including 0x36daff4..0x36daff9 to 0x36db15f.
The caller and search have no LSDA. The comparator rejects truncation
and a single bit flip at each target record byte, including pointers.

Runtime logs: offline.log records full source and target records, RELA,
ranges and verdicts. No captured execution. No new text registration or
gate. Shared records must be deduplicated. Personality implementation,
link layout and the rest of staking remain open. Next trace both
iterator panic calls to their location records and actual callee.
