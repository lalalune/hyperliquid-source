# RE-005 #3917 active epoch for finalized withdrawal votes

Bridge on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a468a2538da756b9d51b216bfc40b37a65492347. Independent Rust.

## Reproduce

From the repository root with Python, Capstone, GNU readelf and rustc
1.95.0 (versions in offline.log), run

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/active-epoch-finalization
python3 -B "$q/replay.py"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

The replay extends fresh-finalization-chain's FDE and slot checks and
invokes that packet for its caller, tracker and ledger checks plus both
locked offline Cargo profiles. Only reconstructed Rust runs.

## Evidence

- Change types: non-ui
- Proof of change: previously FreshWithdrawalState required independent
  injected voter bytes and authority. finalize_signed in
  src/bridge/src/finalized_withdrawal/epoch.rs binds both to one SnapshotStore.
  The existing locked staking test dependency is now a library dependency.
- Runtime logs: offline.log records source hashes, decoded instruction bytes,
  original ELF VAs, relocations, FDEs and the unfiltered test summaries.
- Test results: 69 passed per profile including three epoch_finalization tests.
  53 new last-byte instruction mutations rejected. Base make doctor and
  make verify passed. Base make catalogue-check reported stale README.md.

## Implementation and comparison

Observed RDX becomes RCX at 0x2c02dfd. Exchange+0x3f08 becomes R8.
At 0x44d7b61..76 its +0x58 word, the original pointer and signer feed
0x36ca5b0. That body scans 16+4 bytes at flat row+0x40 or value+0x20,
overwriting both 16-byte key halves on hits and continuing in both loops.
It returns 0x1a2 with key at +2, 0x2b without a hit or 0x9b with zero
at +8 on missing epoch. Only initialized synthetic padding is exposed.
The saved history reaches R9 at 0x44d7df2. Both calls to 0x36872c0 use
0x36c7f70 and its 0x422e0f0 comparison. The high bit shift, doubling,
unsigned multiply by three and cmp/sbb/setb implement a strict threshold.

Interpretation assumes well-formed key-ordered snapshots, so the last
matching signer selects the greatest key. Fixtures reverse input order,
flip each signer byte, distinguish hot address and signer, truncate an
epoch, exercise error precedence, repeat votes at exact two thirds,
change weights before insertion and overflow a u64 total.

## Results and limitations

Semantic integration only. No masks, compiled identity or gate proposed.
No signature authentication, native tree layout, unwind or captured runtime
comparison. Next trace the voter collection at 0x451d640.
