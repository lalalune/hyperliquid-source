# RE-008 #3928 · Which captured staking rows become execution updates?

Linux x86-64 node #115 staking, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 64a8ef0f7e436d2fa73722f8a90dd476b0f83b99. Independent MIT Rust
in src/node115-staking/src/snapshot/history.rs and tests/execution_history.rs.
Previously the staking capture only kept the cap and active stakes.
before.log records the absent full capture. This adds capture and bounded
publication for ExecutionStakeRow using the existing upsert and retention.

## Reproduce

From project root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 (59807616e), existing Cargo.lock. Use make fde-index if absent.

```sh
r=research/work-items/RE-008-staking-restore-3c374e0/execution-history
python3 "$r/check.py" | diff - "$r/static.log"
bash "$r/replay.sh"
bash "$r/compare.sh"
(cd research/work-items/RE-008-i3928-register-validator-emulation-115 && sha256sum -c MANIFEST.sha256)
```

## Observations and inference

static.log binds three complete linear FDE decodes by hash and records
selected bytes, all calls and both RELATIVE bindings. Text VAs minus
4096 give file offsets. 0x420b9c0 reads the first 16 bytes and the map
at +0x10. The +0x40 count gates the second clone via 0x391c6a0.
Its descriptor lands at stack +0x50 relative to payload base +0x20.
0x420baff passes this payload into staking+0x48. The walker uses
state+0xdd0, exactly context+0x48 with context at state+0xd88.

0x2af6b6e steps backward by 80 bytes, with payload at row+8.
Both branches also call 0x239a690 for the tree. This decrements the
remaining count, descends rightmost edges using count +0x37a and
children +0x380, and climbs via parent slot +0x378 on exhaustion.
For cursor i, 0x239a7ee and 0x239a8f2..0x239a8fe return key at
node+8*i and payload at node+0x60+72*(i-1). Hence reverse key order
for a valid tree. The bounded path stops on unsigned <= before the
+0x28 count check. Both paths skip empty active maps, even when
members exist. A zero cap does not suppress a nonempty source.
Both calls use 0x64e74f0 to reach the projection in ../execution-signers.

## Evidence and limits

tests.log records 14 tests per profile, nine local corruption controls
in static.log, and the producer verifier replay. compare.sh adapts the
adjacent packet's parser to capture 332 target-derived fixtures then
clear the live inputs. Per profile 996 scans checked absent, below and
equal cutoffs. Three empty sources were omitted and 329 published
payloads matched the interpreted keys and weights. Scan expectations
come from the branches above. No whole-walker emulation. The live
history.rs pin was refreshed after the original register-validator
replay matched offline.log and both Rust profiles passed.

The caller supplies the independent member set and chain group.
Assumes valid ordered histories and successful allocations. No captured
execution, byte comparison, masks, new registrations or gate changes.
This produces the second execution vector only. Next trace how the
receiver applies those newest-first updates to the validator-set history.
