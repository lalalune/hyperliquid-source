# RE-005 #3907 ClientBlocks vector length and reservation

Serialization, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and Rust base 9f0d32d5a02197f243e0b4cf8b59fa917187eb79.

## Reproduce

Repository root, Bash, Python 3.12.3, Capstone 5.0.7, Cargo and rustc
1.95.0. Only the independently built Rust runs natively. Static analysis
uses the adjacent rpc-pair-stores imports and tools/x86_115.py.

    set -eu
    p=research/work-items/RE-005-node115-serialization-behavior-emulation/rpc-vector-length
    bash "$p/build.sh"
    python3 -B "$p/vector.py" work/i3907/length-{a,b}/probe >work/i3907/length.log
    cmp "$p/offline.log" work/i3907/length.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: Previous pair traces took the server error arm. For
00 00, the response at VA 0x5aac7c0 calls 0x5824f20 at 0x5aac979,
then 0x5824f3c reads a u64 at 0x5821250. Zero length reaches
0x582507f and returns response words (3,0,0,8,0). Failed lengths
and reservations propagate through 0x5aac986 to response tag 5.
With a limit, 0x5824f5d rejects counts >= 2^60 before multiplication.
Carry at 0x5824f6e also skips the store at 0x5824f74. Ordinary excess
keeps the increased charge. For prior zero, count 2^60-1 already
overflows addition because the prefix charged 16.

Runtime logs: offline.log records limit, prior, wire hex, remaining,
charge and active result (ok length, 0 additional, 2 or 3 expected
found), followed by FDE hashes, visited instruction bytes and edges.

Test results: Both identical release probes through src/bincode-fork
GossipResponseWire match 162/162 cases including short payloads,
invalid markers, padded zeros and maximum prior budgets. Three in-memory
mutations of scale, threshold and refusal tag change the result.
All seven existing placed bodies match 2,843/2,843 bytes without masks.
The cold u32 body is compared but these outer tags use fast paths.

No new registration or gate. Allocation, callbacks, inactive fields,
independent relocation placement and component identity remain open.
Next trace nonempty vector first-row failures and the 65536-row cap.
