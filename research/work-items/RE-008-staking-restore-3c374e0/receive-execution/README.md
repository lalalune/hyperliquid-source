# RE-008 #3928 · Receiving jail and signer histories

Linux x86-64 staking, node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 6b4f73f939e93513668e4793164f5d14d4c95d11. MIT Rust in
src/node115-staking/src/snapshot/history.rs and tests/receive_execution.rs.
Before, publication stopped at two vectors (before.log). Local capture
overwrites hits and has caller-defined retention. Reusing it unchanged
would allow conflicting rounds to alter the receiver.

## Replay

From project root on Linux x86-64 with existing Cargo.lock, rustc 1.95.0
(59807616e), Python 3.12 and Capstone 5.0.7. Run make fde-index if absent.

~~~sh
r=research/work-items/RE-008-staking-restore-3c374e0/receive-execution
python3 "$r/check.py" | diff - "$r/static.log"
bash "$r/replay.sh"
bash "$r/compare.sh"
(cd research/work-items/RE-008-i3928-register-validator-emulation-115 && sha256sum -c MANIFEST.sha256)
~~~

## Observations

static.log retains 13 complete linear FDE decodes with hashes and bytes
at ELF VAs (file offset VA minus 4096 in .text). At 0x2cbff63 the
full producer returns into rsp+0xe0. The +8/+16 vector pointer and
length go to 0x5acfd40 with destination rsp+0x78. The +32/+40 pair
goes to 0x5ad0110 with destination rsp+0x50. The 0x90-byte output
therefore places jail rows at +0x28 and stakes at +0.

Tree equality at 0x4dc3c35 and 0x4dc6435 selects tag one. Ring equality
returns zero at 0x57f5eb1 and 0x57fb701 which also selects tag one via
0x4dc3b81 and 0x4dc6397. On that tag both receivers read the resident
payload. The jail path reaches the drain loop at 0x5acff46. Stake
paths rejoin through 0x5ad0169 and release via 0x5b24e80, also used
for eviction. Neither enters the insertion paths. Other tags take
incoming payloads through ring insertion at 0x57ef2d0 / 0x57eec30
or tree insertion at 0x51f2460 / 0x51ed5b0. This implies first value
wins for valid rows, including empty sets.

Both zero-length and exhausted loops reach length >=31 checks at
0x5acffed and 0x5ad053e. Removal continues until <=30. Ring heads
advance with wrap and lengths decrement at 0x4de41f1 and 0x4de3ff4.
Tree helpers descend child zero (+0x170 / +0x2d0), passing zero slots
at 0x51d9b72 and 0x51d9ed2. Thus the oldest keys leave first. The
stake reader 0x595e759 uses anchor +0x20, lag 200 after the saturated
2000 boundary, and a 64-byte ring stride with payload +8, consistent
with the receiver. See ../jail-predecessor for the second reader.

## Results and limits

Twelve instruction mutations rejected. tests.log records 21 tests per
profile plus original registration replay before refreshing its live
pin. Fixtures cover duplicate rounds, independent anchors, empty updates,
and counts around 30 and 64 through 100. compare.log records producer
verification and both profiles using ../execution-signers inputs.
329 published rows and three absent rows matched per profile through
capture, publication, receipt and lookup. Each then received a second
batch at the same key. Expected payloads come from the producer model,
while duplicate and eviction rules come from the branches above.
No receiver emulation or captured execution. Assumes valid collections
and successful allocations. Physical ownership, drop internals, unrelated
output fields, ABI and relocation closure remain open. No byte comparison,
masks, new registration or gate. Next check incremental cursor advancement
at 0x2af7435 independently of full initialization.
