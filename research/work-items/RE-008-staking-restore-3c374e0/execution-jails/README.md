# RE-008 #3928 · Paired execution histories

Staking, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7142fe8403699873349b119f848a5e96f827778e. Independent MIT Rust
in src/node115-staking/src/snapshot/history.rs and tests/execution_jails.rs.
The new test previously failed to compile (before.log). Stake-only publication
could not convey jail changes or represent the shared option tag.

## Reproduce

From root with existing lockfile, rustc 1.95.0 (59807616e), Python 3.12
and Capstone 5.0.7. Use make fde-index if needed.

~~~sh
r=research/work-items/RE-008-staking-restore-3c374e0/execution-jails
python3 "$r/check.py" | diff - "$r/static.log"
bash "$r/replay.sh"
(cd research/work-items/RE-008-i3928-register-validator-emulation-115 && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

static.log records full linear decode bounds and hashes for six FDEs,
selected bytes and calls at ELF VAs (.text file offset VA minus 4096).
0x2cbff63 passes tag zero. 0x2af7435 passes one. The same bit gates
both walks at 0x2af66c6 and 0x2af6ac1, with separate bounds at +8
and +16. The first history is state+0xed8 (staking+0x150).
Both ring arms step back 32 bytes. 0x239a110 descends via rightmost
edge +0x170 indexed by count +0x16a, climbs via +0x168 and returns
key node+8*i with payload node+0x60+24*(i-1). The bounded arm exits
on unsigned <=. Both null roots still reach 0x22bad90. Its helper
0x2506ac0 copies 16+4 bytes per key, and zero count yields an empty
set at 0x22baed7. Both append paths increment length. Thus an empty
jail row survives, unlike an empty stake source (../execution-history).
The returned counts are at +0x10 and +0x28.

## Results and limits

Nine local instruction mutations rejected. tests.log records 15 tests
per profile and register-validator replay against its original log.
Ten paired cases per profile cover a wrapped deque and tree, empty clear,
last-byte differences, zero, maximum and asymmetric bounds. Expectations
use the observed branches. Static model only, assuming ordered inputs and
successful collection. No captured execution, binary match, masks, full
helper closure, registration or gate claim. Next check existing-key
handling and eviction at 0x5acfd40 and 0x5ad0110.
