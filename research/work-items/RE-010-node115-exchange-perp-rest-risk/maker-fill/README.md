# RE-010 #3919 exchange — ordinary perpetual maker exhaustion

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 4f2906ac433a534a0db5eb1011f6e820c6e531cf.

## Reproduce

From root with cached crates and versions in offline.log

    q=research/work-items/RE-010-node115-exchange-perp-rest-risk/maker-fill
    bash "$q/check.sh" >work/maker.log
    cmp work/maker.log "$q/offline.log"
    for mode in '' --release; do
      cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test trading $mode
    done
    bash "$q/../rest-count/check.sh" | grep mismatches
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Use argument before with this packet on base to reproduce before.log.
The probe extends the parent reservation fixture and cancel-release replay.

## Evidence

Change types: non-ui

Proof of change: ELF VA 0x23ed1dc subtracts the approved fill from
maker +0xe0. Call 0x23ed233 reaches 0x25da3e0 which replaces live size
and updates the total by removing old then adding new. At 0x23ed5d3
only zero queues a 32-byte tag-zero row from +0xf0 and +0xf8. Two
0x90-byte copies carry the vector pointer and length to rsp+0x6f8.
After index processing, 0x23edcfe selects reason 1 for tag zero and
0x23edc8e calls 0x23ce3e0 with the queued OID and owner. That is the
ordinary cancel-release path, including 0x23d025e and 0x23d029c.

Runtime logs: offline.log retains FDE hashes, bytes and static slice
results. Input is parent Fixture plus fill. Output is live, count,
book total and parent ledger fields. The count projection subtracts
the queue length from eight using the independently replayed rest-count
result for a positive count. Assumes valid lookup, spare vector capacity,
no intervening changes, ordinary unlinked maker and successful risk
approval. Skips journal, secondary index and settlement helpers. Parent
allocator, logging and capacity stubs apply. No captured execution.

Test results: Previously raw Books insertion removed a filled maker
without exchange effects. Each map and profile differed on 12/48 rows.
Now 0/48 across two DEXs, both sides, three ledger states and fills of
1, 12, 24 and 25 of 25. Reversing the zero branch or releasing live
instead of original diverged. Rust checks stale owner, price, excess,
self and duplicate full fill. See regression.log for adjacent tests.

Exchange::apply_perp_fill uses a bounded IOC slice to exercise existing
FIFO book mutation after approval. No actual taker remainder is inserted.
Position updates, fees, risk decisions, linked and reduce-only makers
remain open. No compiler comparison, masks, registration or gate.
Next resolve the self-trade removal branch before a fill is approved.
