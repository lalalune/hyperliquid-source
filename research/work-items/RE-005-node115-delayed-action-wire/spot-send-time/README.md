# RE-005 action-wire · spotSend descriptors and time helper

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5050fc9a59afe1676c295b26dd025bc3f46ff883.
Independent MIT Rust in src/node115-signed-action-four-field/src/string_record.rs.

## Reproduce from repository root

```sh
d=research/work-items/RE-005-node115-delayed-action-wire
w=$d/spot-send-time
python3 "$w/replay.py" | diff - "$w/offline.log"
python3 "$d/usd-send-withdraw/replay.py" | diff - "$d/usd-send-withdraw/offline.log"
python3 "$d/string-record-bodies/check_strings.py" | diff - "$d/string-record-bodies/offline.log"
for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
(cd "$w" && sha256sum -c MANIFEST.sha256)
```

Offline only. Tool versions and hashes in offline.log and tests.log.
The adjacent usd-send-withdraw replay uses wei-record-dispatch/check.py
for ELF reads and builds string-record-bodies/probe.rs with rustc -O
--edition=2021. Only reconstructed Rust executes.

## Evidence

Change types: non-ui

Proof of change: The base rejected 0xa3. At 0x2bcbbf0 subtracting 0x86
selects slot 29. Its signed displacement at 0x609650 leads to 0x2bcde2d,
which supplies the eight bytes at 0x459620 and advances by one word.
offline.log includes the arm, dispatcher prefix and both full FDEs below.
Addresses are ELF VAs, code offsets VA minus 4096 and literal offsets VA.

At [0x2413110,0x241351c) the seven-field body reads ID +72, chain +112,
and destination/token/amount via pointer-length pairs +8/+16, +32/+40
and +56/+64 relative to the advanced pointer. This requires 121 bytes
including the action word. At 0x24133a0 it loads time +104 into r8.
The call at 0x24133b6 passes time and the four-byte key at 0x459e8c.
Helper [0x2459630,0x24596b5) skips the key on serializer byte +27 zero,
otherwise calls 0x25e8bf0 and checks for 2. Both successful paths pass
the saved value to 0x25e9f10 at 0x2459673.

Runtime logs: offline.log compares 331/331 canonical writes and 331/331
destination/token swaps to the existing RE-015 static model including
prefixes. Three swaps preserved output. All 993/993 individual span
overruns were rejected. Restoring synthetic type strings recovers 14/14
retained successful sample lengths and hashes. Aggregate uses u64 little
endian length before each canonical result.

Test results: 12 tests on base, 13 passing in both profiles including
nonmonotonic overlapping spans and all unsigned marker widths.
Both earlier string replays match. No dependency changes.

## Limits

Successful serialization only. Snapshot checks are adapter policy.
No native error, allocation, signature, compiled byte or relocation
equivalence claimed. No masks, window registration or gate requested.
Next verify the builder address helper and nonce layout of 0x240ba90.
