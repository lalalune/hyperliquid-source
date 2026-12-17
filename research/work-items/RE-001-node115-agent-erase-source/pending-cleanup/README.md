# RE-010 #3914 · Pending removal through reverse and nonce cleanup

l1-shared, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2ea273f079343f5c613421bd823acd0536d6406e.
From root run `bash research/work-items/RE-001-node115-agent-erase-source/pending-cleanup/replay.sh`.
The log captures tool versions, hashes, earlier approval replays, tests,
ELF VA disassembly and FDEs. Offline static analysis and reconstructed
Rust only. Retain historical sources at the base, refresh parent lib hash
after replay.

## Observations and inference

Previously a replacement permanently locked its owner in this projection.
At 0x2be3ecd slot 0x64e7900 resolves to 0x3be8660. RDI points at the
tracker, RSI at twelve clock bytes and RDX at exchange +0x968. The
+0x120 map passes through 0x3ed2e10 to 0x3d96e50. The latter drains
per-owner entries via 0x39139b0. For a 32-byte entry the signed day at
+20 then unsigned seconds and nanos decide whether to skip it. Equality
falls into 0x3913b4e, copying the first twenty bytes. The outer pass
checks remaining length, compacts surviving 56-byte rows in order and
feeds addresses into 0x3d3a760. Its memcmp, 20-byte stride and the
ordered tree walk via 0x39094e0 support a sorted unique address set.

0x3be877c checks the reverse map even when the pending owner differs.
A reverse miss still reaches 0x3be8845. Membership in the separate map
skips removal at tracker +0xd8. Singleton compares all twenty bytes,
multi-key lookup returns one at 0x3ed27cc. The reverse and nonce
multi-row removers copy last rows of 48 and 64 bytes into vacated slots.
The tracker-transfer packet supplies field identities. The caller supplies
membership explicitly. No assumption about that map's business purpose.

## Comparison and limits

check.py decodes the comparison block at text VA minus 4096 with Capstone
and evaluates its flags on synthetic projections. Surrounding map operations
are independently modeled from the trace. probe.rs compares ordered pending,
reverse keys and nonce keys plus surviving nonce contents. All 768 cases
agreed, including empty owners, mixed deadlines, repeated keys and absent
bindings. Mutating equality, empty-owner removal, traversal direction and
membership changed 317, 397, 82 and 722 outputs respectively. The Rust test
also checks replacement, blocked reuse one nanosecond early, cleanup across
midnight and successful reuse. No native allocation, runtime, whole-function
byte comparison, normalization, registration or gate claim. Next connect
the nonce entry lookup to the decoded rows and admission counters.
