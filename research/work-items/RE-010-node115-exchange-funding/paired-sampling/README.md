# RE-010 #3919 exchange sampling and auxiliary timestamps

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 65db58fc8363a781c9ef765485d32f37a2303f19. MIT. From repository root

    q=research/work-items/RE-010-node115-exchange-funding/paired-sampling
    bash "$q/run.sh" >work/sampling.log
    cmp "$q/offline.log" work/sampling.log
    (cd "$q" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: the existing producer applied an individual list to
caller-selected maps. Sampling::sample in src/node115-funding-read-reset
now drives paired collection, a fresh shared auxiliary map, and the two
timestamp stores. RE-014-node115-funding-sample-writer identified the
0x54b76c4 bridge. Here a second caller at 0x2be08f4 follows the skip
edge of the distribution guard at 0x2be0629. The evaluator checks both
callers independently on each input. Addresses are ELF VAs.

| Operation | FDE 0x54b66b0 | FDE 0x2bdf8f0 |
|---|---|---|
| Snapshot R14 then load owner +96 | 0x54b73ff | 0x2be0629 |
| Commit sampling bucket +0x4170 | 0x54b7501 | 0x2be072b |
| Unequal lengths, diagnostic 5 | 0x54b7596 | 0x2be07c0 |
| Test paired ledger +0x378 | 0x54b7754 | 0x2be0984 |
| Auxiliary insert | 0x54b776b to 0x4dd9ad0 | 0x2be099b to 0x2dc3de0 |
| Inspect shared length | 0x54b7815 | 0x2be0a45 |
| Clear dates on empty | 0x54b7923 | 0x2be0b53 |

The owner clock selects the bucket. R14 supplies separate unmodified
words. For nonempty auxiliary output the first stamp at +0x4208 is
initialized only on date zero and +0x4214 is always replaced. An empty
pass clears just the two date dwords, preserving seconds and nanos.
A skipped pass touches neither. The names first and latest describe
these writes only. Stop before duration conversion on nonempty output
and at the jump following the empty stores otherwise.

Both traces check the initial empty header then reserve eight slots.
Actual vacant and occupied operations on key 9 take tags 1 and 5.
When both metadata words equal 2^63 the last value is 22, replacing
21 from row zero. The sample descriptor lookup is contracted to one
existing key with room for two writes. Tag 2 suppresses the final write.
The timer, ledger preparation/destruction, collector output, diagnostic
and list release are contracts. Check the four bridge pointers and
144-byte releases. No collector internals, allocation, panic, scheduler
or captured execution claim.

Runtime logs: offline.log contains versions, hashes, raw bytes, exact FDE
bounds, controls and target streams. After FDE lines each numeric row
starts with owner words, period, old bucket, row and ledger counts, mask
and old first date. Results give admission, bucket, diagnostic and list
counts, auxiliary length and value, six endpoint words, then each sample
length and payload bits. The two observations must agree before printing.

Test results: 224/224 paired observations match debug and optimized Rust.
112 entries include 64 diagnostics and 40 nonempty auxiliary results.
Four mutations distinguish equality, sentinel, first-date guard and clear
destination. Seven crate tests per profile. Historical timed-ledgers and
pending-time replays exclude only the changed lib.rs hash line. Original
logs remain at the base revision. No byte masks, placement registration
or full-scope gate. Next resolve elapsed-time conversion via 0x64e0fc0
and the threshold at owner +0x4200 before auxiliary reporting.
