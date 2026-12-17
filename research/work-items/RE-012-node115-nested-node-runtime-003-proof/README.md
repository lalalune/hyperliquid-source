# RE-012 #3927 · Node #115 replay encoder error results

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base `919b287a3862753dd12f04ad84b687978d2d14cb`.
All addresses are original ELF VAs.

What reaches the two replay owners when the count or write pass returns an
error? [Carrier evidence](../RE-017-node115-replay-connection-carrier/README.md)
establishes the successful vector path. The [transport twin comparison](../RE-012-node115-transport-encode-and-diag-twins/README.md)
covers the wrapper with relocation exclusions. This packet resolves the
replay-specific zero marker, error table and destination stores together.

## Observations

* In `src/node-runtime/wire/encoder/Cargo.toml` the library is the shared
  replay encoder using the runtime client and varint writer. The child tests
  import existing fixtures. Production `src/node-runtime/src/connections/replay.rs`
  calls `encode_replay_payload` and, for blocks, `encode_replay_block(block, None)`
  with Rust error propagation. Gossip RPC uses a separate ClientBlocks path.
* The callback saves DL separately. Both the original pair at 0x5a63138 and
  the retained first word plus zero at 0x4fba243 enter 0x5861530 with EDX zero.
  The latter helper is bound through RELATIVE slot 0x64ebba0 and skips
  serialization on a null first word. The saved marker selects 0x4e45cdb
  and later 0x58615af, bypassing the alternate call and diagnostic check.
* At 0x58234c0 and 0x582353f the comparisons use **dwords**. On inequality
  the count and write paths copy 32 bytes from stack +0x10 and +0x38
  respectively to the result. The latter also calls through 0x64df4a0 for
  nonzero capacity. At 0x58615af the wrapper compares the **qword** to 8.
  Equality copies the three following words. Inequality stores (0,1,0)
  before indexing signed dwords relative to 0x935d60.

| Qword tag | Destination | Normal continuation |
| --- | --- | --- |
| 0,1,2,4,6 | 0x5861621 | Return directly |
| 3 | 0x58615fd | Skip if word 1 is zero, else call via 0x64df4a0 with word 2 and word 1 |
| 5 | 0x5861619 | Call 0x57e1970 with word 2 |
| 7 | 0x5861607 | Call via 0x64df4a0 with word 1 and size 16 |

Word 0 is the tag. On normal returns and successful 40-byte allocations,
the full and stripped callers both copy the three words to owner offsets
+16,+24,+32 after two ones. Neither tests the length before those stores.

## Interpretation and limits

Under the existing Vec layout and SysV callee-save assumptions, each such
failure independently produces an empty owned payload. A missing stripped
owner for a null first word remains distinct. This is a conditional native
binding. No Rust error variant has been tied to a reachable native tag.
Do not suppress Rust errors based on this result alone. Next trace a concrete
child error producer including the upper tag bits. No out-of-range tags,
unwind behavior, cleanup internals, enqueue outcome or delivery are claimed.
No binary execution, new byte membership, source equivalence or gate change.

## Offline replay

From the repository root with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7
(x86-64 Intel detail) and Rust 1.95.0, the following checks passed.

```sh
p=research/work-items/RE-012-node115-nested-node-runtime-003-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node-runtime/wire/encoder/Cargo.toml
python3 -B "$p/verify.py" >work/n3replay
cmp "$p/offline.txt" work/n3replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Raw selected instructions and table](offline.txt) include unmasked bytes.
RIP operands are displayed as resolved VAs. Five actual PC-relative FDE
records bound the selected paths. Two in-memory corruptions redirect tag 3
into an instruction and to tag 7's valid cleanup entry. Both are rejected.
Five existing Rust fixtures passed. They cover wire outputs only.
