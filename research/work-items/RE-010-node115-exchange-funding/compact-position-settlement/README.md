# RE-010 #3919 exchange compact positions through funding settlement

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bd0251b656f94013ec975ea80082348a2e3f48cb. From repository root run

```sh
bash research/work-items/RE-010-node115-exchange-funding/compact-position-settlement/check.sh
s=src/node115-funding-settlement-user
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
cargo test --offline --locked --release --manifest-path "$s/Cargo.toml"
python3 -B research/work-items/RE-006-node115-funding-user-source/verify.py
```

## Evidence

Change types: non-ui

Proof of change: The Rust settlement helper required a BTreeMap, so the
prior iterator probe projected positions into sorted storage. The new
settle_compact in src/node115-funding-settlement-user/lib.rs passes mutable
deque entries straight to the same arithmetic as settle. No additional
allocation for the input or dependency change. The existing source manifest
was refreshed after replay of 727 facts, 39 negative controls and the
7,000-case reference. Historical logs retain their original source hashes.

[probe.py](probe.py) follows the original serial mapper at 0x3914040,
call at 0x391419a, compact split at 0x42053dc and iterator call at
0x42054ff. It checks the two returned pointers after every next call and
the final null key. In tag 2 the exhausted first slice is exchanged with
the second, the cursor advances 72 bytes and the value starts at key+8.
At 0x391419f the probe reads settlement output and original account slots.
All addresses are ELF VAs. Only the first user is observed.

Test results: [compare.rs](compare.rs) receives only head, length and keys.
Both Rust builds matched all 145 target rows, 535 positions and 530
records. All five heads, lengths zero through five, 79 wrapped cases.
For length four all 24 permutations are tested per head. Unsorted inputs
are diagnostic controls, with no claim that production admits them.
At head four, keys 0,1,2,3 yield total 9223372036854775806, cross -1
and winner 0. Keys 2,0,1,3 yield total 0, cross -9223372036854775807
and winner 2. tests/compact.rs retains both regressions. Changing the
stride to 64 or the value offset to 16 fails pointer checks.

Runtime logs: [offline.log](offline.log) includes versions, hashes, full
rows as unsigned words, controls, FDE bounds and focused disassembly.
After the input prefix come count, total, cross, optional winning key
and magnitude, then asset/payment/size/rate bits/notional per record,
then key/isolated balance/three accumulators per position.

## Limits

MIT independent Rust, locked local crate and rustc sysroot. Static target
interpretation only with parent settlement.py allocation and logging
contracts. No ABI, compiler identity, masking, new registration or gate
claim. Storage admission and promotion are outside this probe. Next test
faults after crossing the wrap with the compact API and compare untouched
suffix state through the serial caller.
