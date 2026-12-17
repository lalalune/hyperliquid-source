# RE-005 | ClientBlocks attachment vector sizing and emission

Serialization fork, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 082b03ff3163d93f5149fa6f86cb70e79014c5a0.

## Evidence

Change types: non-ui
Proof of change: src/bincode-fork/src/enc.rs now supplies Encode on
the reader's Attachment type. ClientWire.attachments can use the existing
Vec and byte slice writers directly. Previously this field was decode-only.
Test results: 71 passed per profile including tests/attachment_writers.rs.
Runtime logs: check.log records offline Rust and static reads only. Replay
from the repository root with

    bash research/work-items/RE-005-node115-bincode-fork-codec/client-attachment-writers/check.sh

Versions, hashes, locked dependencies and flags in script and log.
Full selected ELF VA FDEs recheck the RE-017 clientblocks-writer-boundary
vector path and connect its sizing path. 5aaa9d9 and 5aaae09 call the
client row writers. At 4fb66b8 and 4fb6521 both pass the second owner
plus 16 to 5b56e10 and 5b56f70 respectively. Each writes a compact u64
count and walks 40-byte rows, stopping on non-eight. 5822260 copies
two 16-byte halves without a length. 5822370 rejects counters at or
above 2^64 minus 32 before adding 32. Generic array encoding would
partially advance a nearly full counter. The pointer at row +32
provides length at +32 and data at +24. After the compact length,
5b56ead calls memcpy (relocation 64df508) for nonzero bytes.
5b5700b checks carry before storing the payload increment.

## Results and limitations

diff.rs independently assembles 48/48 vectors with the separate scalar
writer, checks sizes and reads actual output through the attachment reader.
Counts and lengths cross 250/251 and 65535/65536. For up to three rows,
794442/794442 headroom cases agree on outcome and retained counter.
A 31-byte ID accounting mutation fails on retained state. Tests include
a one-byte budget deficit and all 37 short destinations for one fixture.
Slice errors and overflow are Rust projections. No captured execution,
allocator, panic, ABI or compiled equivalence claim. No masks, window
registration or milestone requested. Next connect the signature and
header writers before composing the full success row.
