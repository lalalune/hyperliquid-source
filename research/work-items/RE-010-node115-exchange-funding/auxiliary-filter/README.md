# RE-010 #3919 exchange auxiliary iterator exclusions

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 553a676f0d07bdfe0ff3f6f0bc807aed04a8e14b. From repository root

    p=research/work-items/RE-010-node115-exchange-funding/auxiliary-filter
    bash "$p/run.sh" >work/filter.log
    cmp "$p/offline.log" work/filter.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: previously the elapsed gate exposed only admission.
Sampling::auxiliary_entries in src/node115-funding-read-reset/sampling.rs
borrows ordered entries for the selected report. Mode byte 2 skips
u64 keys 125 and 135 while retaining them in the map. No meaning
assigned to these numbers. The mode pointer comes from stack +0x388.

| ELF VA | First path | Second path |
|---|---|---|
| Insert call | 0x54b776b | 0x2be099b |
| Admitted | 0x54b78d6 | 0x2be0b06 |
| Copy 80 bytes | 0x5346dd0 | 0x22c06b0 |
| Additional collector | 0x5b89b80 | inline |
| Filter FDE | 0x543ee50..0x543ef7d | 0x294c650..0x294c77d |

Runtime logs: offline.log includes raw disassembly, versions, hashes,
bounds and matched target streams. Each numeric row gives mode, initial
head, count and keys then output count and ordered key/value pairs.
Input value is 1000 plus position. Interpret insert calls from a reserved
capacity-eight header, then resume at admission assuming the preceding
gate passed. Follow first call into iterator and repeat that helper with
the same advanced descriptor until null. Both slice segments are tested.
Model external copies by snapshot, without dynamic symbol resolution.
The Rust comparison uses sample with one sentinel ledger and tag 1.
No allocation, promotion, tree iterator, subsequent report processing,
compiled identity, masks, registration or full gate claimed.

Test results: both paths match debug and release for 280/280 inputs,
1024 returned pairs per path and 24 empty outputs. Detected mutations
of both excluded keys, mode and occupied replacement. Seven crate tests
per profile. Historical elapsed-sampling replay differs only by sampling.rs
hash. paired-sampling passed 224 comparisons and timed-ledgers, then
pending-time hit a base src/exchange/Cargo.lock update requirement under
--locked. Base catalogue-check flagged stale README.md. Both outside scope.
Next resolve the tree iterator at 0x51347f0 and 0x2388170 after promotion.
