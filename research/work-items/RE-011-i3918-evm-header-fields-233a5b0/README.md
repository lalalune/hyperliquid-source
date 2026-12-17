# RE-011 · #3918 · MessagePack block header field writers

EVM Slice B, bx_kg44v4m7_agent-2. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `3e9c5cf69`. This packet and fp-evm.json add comparisons for
three previously unregistered callees of the header at ELF VA 0x22daf00.
The rebuild reuses the transaction packets' object reader and compiler driver.

## Observations

The verifier checks four direct calls from the complete 0x22daf00..0x22db3a6
FDE using [fields.tsv](../evm-tx-rmp-struct-serializers-115/fields.tsv).
Each callee checks byte +11 and, if set, calls 0x25e8750 before processing
the value. Failed key writes bypass the value. The blob gas
writer passes the entire tagged field onward. Presence is tested by the caller.

| Entry | Key | Value destination | Transfer |
|---|---|---|---|
| 0x233b840 | receiptsRoot or mixHash from caller | 0x298c640 | tail |
| 0x233b900 | logsBloom | 0x298a920 | tail |
| 0x233a5b0 | blobGasUsed | 0x2967a00 | tail |

The two hash calls at 0x22db0fb and 0x22db1fc share a writer that forwards
the key supplied by the caller. The other two writers load their own keys.
At 0x22db277 the parent tests the input word before calling 0x233a5b0.
The model uses a pair of words for that opaque option. Only the reference
is passed on. Leaf behavior, nested layout, error contents and unwind
equivalence remain unresolved. Eight other candidate writers and the parent
already occur in dependency shards and earn no new credit. Next investigate
the extraData/input writer at 0x233a820. No gate change.

## Evidence

Change types: non-ui

Proof of change: Three complete .eh_frame FDEs and equal-sized Rust STT_FUNC
sections. 244/270 raw equal bytes, zero raw-equal functions, 238/238
non-relocation bytes equal. records.json retains all raw diff offsets and
eight four-byte PC32/PLT32 operands. Each symbol has a unique destination.
All two embedded keys match. No table references occur. bodies.bin contains
the concatenated unmodified object bodies.

Test results: Two tests cover both key modes, error stops, fixed fields and
optional arguments with recording leaves. Rebuilding with a bloom call
redirected to the hash leaf fails the bijection check. An equal-length bloom key change fails
literal comparison. Two builds reproduced the same records and bytes.

Runtime logs: [offline.log](offline.log) contains exact versions and commands.
Run from this directory. The verifier uses rustc 1.95.0, edition 2021,
binary crate, -O, one codegen unit and object emission. Static comparison only.

```sh
CARGO_TARGET_DIR=../../../work/b3918/cargo cargo +1.95.0 test --offline --locked
python3 -B verify.py --rebuild
sha256sum -c MANIFEST.sha256
```
