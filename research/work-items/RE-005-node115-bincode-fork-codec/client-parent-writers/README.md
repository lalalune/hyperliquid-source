# RE-005 | ClientBlocks parent certificate writers

Serialization, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 80e59a9e377d049db6aaf5f1c7f0e5950379a52d.

## Evidence

Change types: non-ui
Proof of change: src/bincode-fork/src/enc.rs adds Encode for BlockSignature,
QuorumWire, TimeoutWire and BlockParentWire. Before implementation, adding
tests/parent_writers.rs and running the dev command below with --test
parent_writers produced the missing trait errors in before.log.
Test results: 74 passed in each profile, locked offline dependencies.
Runtime logs: check.log contains versions, hashes, actual ELF VA FDE
bounds, disassembly and a deliberately flipped recovery fixture failure.
From repository root run

    bash research/work-items/RE-005-node115-bincode-fork-codec/client-parent-writers/check.sh

The script retains instruction bytes and removes objdump's unrelated nearest
symbol labels. It uses readelf -wf plus objdump -wd -Mintel. No target execution.
The header pair 5967060/5967290 references dwords 459e6c and 45a05c
(0/1). The second arm writes a compact word, quorum, timeout votes via
4de66a0/4de6670 and an optional quorum via 4e05700/4e05550.
5966a30/59668d0 take five words at +20 through +40 hex, fixed 32 bytes
and either tree or deque traversal. 58265d0/58275b0 walk 96-byte rows,
58263c0/58267a0 walk 104-byte rows with a compact word following the
fixed 20-byte signer. The tree calls at 51ffcb3/51ffd18 and
5200011/5200037/520008f corroborate both orders. 59681d0 calls
5822910 eight times, checking success tag 8 before continuing.
59682c7 loads a pointer at +0x40 and 59682cc reads one byte through it.
The wire projection represents that byte directly.

## Results and limitations

Independent literal fixtures cover 15 parent shapes including 250/251 votes,
15 final-byte truncations, 256 signature octets with all compact widths
and 69 counter states around fixed writes. See tests/parent_writers.rs.
Vote inputs represent traversal order. Map construction, duplicate resolution,
allocation, native panic behavior and ABI remain outside scope. No compiled
comparison, masks, registration or gate claim. Next join the packed timestamp
and proof option with these writers in ClientBlocks success.
