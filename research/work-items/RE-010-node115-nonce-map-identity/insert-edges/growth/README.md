# RE-010 #3914 — nonce row growth and failure paths

Linux x86-64 node #115, l1-shared, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base eb814d843a55cfe9d1715d21ab68c8b031b8755d. Static ELF observations
and an inferred capacity contract. Changes confined to this packet.

## Reproduce

Run from root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e). Uses the parent packet's exact builder, paths, Cargo.lock,
release ThinLTO options and remaps. Only independently built probe outputs
and static captured bytes are read.

    g=research/work-items/RE-010-node115-nonce-map-identity/insert-edges/growth
    python3 -B "$g/growth.py" >work/growth.log && diff -u "$g/offline.log" work/growth.log

## Evidence

Change types: non-ui
Test results: edges.pair with check=inspect passed on both freshfind builds from the parent comparison (probe, entry, sweep and builder unchanged since 1eadc8d38b2f88783057165b13c880ee5f1351cf). Identical reports, eight capacity cases, 604 single-byte mutations rejected in the four full bodies including displacement fields.
Proof of change: previously the insertion calls ended at inferred symbols. Both direct calls and grow_one via slot 0x64e6288 converge at 0x43bd550. The probe routes the third through grow_amortized. Both pass alignment 8 and stride 64 and store pointer then capacity on success. Both insertion and growth use 0x141e264 on error. Its zero first argument routes to 0x141e280 (capacity overflow, raw_vec/mod.rs 28:5), otherwise to 0x141e251 (allocation error).
Runtime logs: offline.log records the two build comparison, raw bodies, ELF VAs, all slots, destinations, lengths, linked text hash and negative controls. No runtime execution.

## Results and limitations

Four compiled symbols versus complete target FDEs, in order finish_grow,
handle_error, capacity_overflow and handle_alloc_error. Raw 264/302,
outside ten four-byte PC-relative fields 262/262. Zero raw-equal bodies,
four normalized-only. Each field is checked independently via .rela.text
and the decoded destinations, including resolved GOT slots or data.
These ranges already have dependency coverage. No registration or gate.

At full capacity c the probe passes c as length and compares c+1 with
2c. For c >= 1 doubling dominates, and at zero both floors give four.
For valid 64-byte rows c <= floor(isize::MAX/64), so these additions
fit. The decoded arithmetic slices support this inference. The log
checks the boundary where the new byte count stops fitting. The 38-byte
wrapper plus separate helper is still different from the 100-byte target.
No credit for their complete bodies, allocator implementations, unwind
metadata or final panic handlers. Probe realloc, mallocx and malloc have
different extents. Next reconcile reserve_rehash allocation and old-table
cleanup at 0x3ee0ed0, including the target call to 0x3ddd030.
