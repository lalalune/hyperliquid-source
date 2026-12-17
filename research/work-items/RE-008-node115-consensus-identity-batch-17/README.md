# RE-008 · #3926 · Consensus channels and the values they carry

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Batch 15](../RE-008-node115-consensus-identity-batch-15/README.md) matched the
channel ends and [batch 16](../RE-008-node115-consensus-identity-batch-16/README.md)
the messages. What do the remaining channels carry, and how is a channel
emptied and freed?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
15,814 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Message types](source/messages.rs),
[channel users](source/channels.rs), [comparison](records.json),
[unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, chain data or networking.

## Findings

58 whole #115 FDEs, 15,814 bytes, are equal outside relocation fields and equal
in full after S + A - P.

| Function | Bytes | Copies |
|---|---:|---:|
| Drop `PeerView`, 176 bytes | 945 | 6 |
| Drop its `View` and its optional map | 168, 57 | 6 + 6 |
| Drop `Status`, stakes inlined | 681 | 1 |
| Drop `Task`, `Message`, `Frame` | 188, 451, 138 | 2 + 1 + 2 |
| Free a channel of `PeerView`, `Stored`, `Task`, `Message`, `Numbered<Frame>` | 268–501 | 5 |
| Drop a counted sender | 270, 137 | 3 + 7 |
| Drop a counted receiver | 137 | 3 |
| Drop a plain sender | 213 | 5 |
| Close and empty a receiver: `Stored` in full, and the guards | 406, 119–192 | 1 + 6 |
| Drop the elements of a list of `Split` and `Timeout` | 180, 311 | 3 + 1 |

- `Task` has at least four variants. In tag order they own a boxed `Outbound`,
  one buffer, a list of `Committed`, and nothing.
- `PeerView` owns, in field order, a list of numbered validator sets, a list of
  numbered `Stakes`, a validator set, an optional small-or-large map and a
  `View` with two more sets.
- The optional map has 32-byte entries. The first set in `View` has nodes of the
  same size as a validator set but its own drop code, so it is a separate type.
- `Status` in the peer tasks is the same type as the 405-byte copy of batch 16.
  Only the inlining differs.
- verify.py gives every callee address one role. It also checks the block size
  that each channel passes to the allocator: 32 values and 32 bytes of links.
- Three unit settings are needed. They are in `records.json` under `builds`.

This replaces the unproven `Task` and `PeerView` layouts of batch 15.

## Limits

- All names are descriptive. `Digest` keys with no value stand for any 32-byte
  entry without drop code; the split into key and value is not known. `PeerId`
  stands for a second 20-byte key type.
- Plain fields are padding to the known size, not recovered fields.
- These callees are bound by role and address but not matched: sender drops
  0x2cdaf10, 0x2cdb3b0 and 0x2cdb850 (581 bytes, 574 in this build), `Stakes`
  0x2310be0, `Status` 0x2780660, `Outbound` 0x57e22a0 and the lock slow path
  0x5bb59d0.
- Three 276-byte list drops, 39-byte map drops at many addresses and two copies
  in other crates have equal bodies, but their element types are unproven. They
  are not registered.
- Functions that another packet registered first are compared here but not
  registered again. `research/byte-windows/fp-consensus.json` lists this
  packet's windows.
- The functions that use the types are stand-ins, not recovered code. Unwind
  tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-17
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
