# RE-010 #3925 vaults — first address fallback through base conversion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 35e37d502ab876ffe7e4646ba02a1db4d9a708e2.

## Evidence

Change types: non-ui

Proof of change: The first cell default in the amount sequence was
externally supplied. BaseFallback::default in
src/node115-vault-weight-update/amount.rs builds its empty row store
and signed start. The selected layout groups a 32-byte store with
one opaque word. A second empty header and the 12 bytes at +104
are modeled only for initialization. Field grouping, element types of
the second header and original source declarations are unproved.

Runtime logs: offline.log traces ELF VAs from the state read at
0x44a9464 through the cold branch at 0x44a96d9. The once service
0x5c87d50 takes the +32 method at 0x648c4b8 from table 0x648c498.
The callback 0x44db370 calls through [rbx] at 0x44db395 and copies
120 bytes back. RELATIVE at 0x64fda80 points at the constructor.
State at +120 starts at 3. The selection at 0x44a947c precedes
0x44a949d via 0x64e6d20 to 0x3beb980. The caller takes word zero.

Test results: Controller candidate [0x44e9f40,0x44e9f8d) is a complete
77/77 raw-equal FDE twice, no masks, object relocations or calls.
Changing start to one still produces 77 bytes but fails equality.
All 77 bit controls rejected. In the static evaluator, the constructor
returns its destination and preserves the last four padding bytes for
three fills. The same memory feeds the loop with flag and mode one.
Across 12 cases empty defaults return four zeros, changing +72 to
one or the sign bit changes words zero and three, and changing +80
does nothing. No overflow events. tests.log records 12 tests per
profile, toolchain and input hashes.

## Reproduce

Run from root with recorded toolchain and lock. The sibling held-default
comparison supplies rustc --edition=2021 -O --crate-type=lib --emit=obj
in temporary directories and extracts symbols using readelf and objcopy.
The prior held replay still passes. Its symbol ordinal changed from 99
to 100 with this addition, so compare its full log at 57658a32f.

```sh
s=src/node115-vault-weight-update
p=research/work-items/RE-001-node115-vault-weight-update
python3 -B "$p/base-default/replay.py" | sed 's/ *$//' | diff - "$p/base-default/offline.log"
python3 -B "$p/held-default/replay.py"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
cargo test --offline --locked --release --manifest-path "$s/Cargo.toml"
sha256sum -c "$p/base-default/MANIFEST.sha256"
```

No captured execution, loop byte match, synchronization proof or gate
claim. The harness starts at the constructor and then the loop, with
synthetic array and context. Next resolve the multi-entry index probe
0x3ee6740 called by 0x4716be0 before this selection.
