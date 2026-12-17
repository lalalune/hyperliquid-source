# RE-008 · #3926 · Status, stakes and buffer channel drops

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Batch 16](../RE-008-node115-consensus-identity-batch-16/README.md) and
[batch 17](../RE-008-node115-consensus-identity-batch-17/README.md) bound several
callees by role without matching them. Are those the same types with other
inlining, and what do the two unexplained channels carry?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
6,461 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Message types](source/messages.rs),
[channel users](source/channels.rs), [comparison](records.json),
[unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, chain data or networking.

## Findings

29 whole #115 FDEs, 6,461 bytes, are equal outside relocation fields and equal
in full after S + A - P.

| Dropped value | Bytes | Copies |
|---|---:|---:|
| `Status` | 371, 372, 585 | 1 + 1 + 1 |
| `SnapshotInner`, optional stakes and peers | 190 | 2 |
| `Stakes`, bare and optional | 200, 232 | 2 + 2 |
| `Parent`, `Option<Qc>`, address-to-number map | 411, 187, 171 | 1 + 2 + 1 |
| Counted senders | 222, 238 | 5 + 2 |
| Plain senders | 171 | 4 |
| Counted receivers, and the numbered receiver itself | 84, 351 | 3 + 1 |
| `Outputs`, two counted senders | 60 | 1 |

- All five `Status` copies of #115 that batches 16 to 18 reach have one layout.
  They differ only in which parts are inlined.
- The channels freed by 0x5a8ee10 and 0x5a8ee80 carry 24-byte numbered buffers
  and plain buffers. verify.py checks the block size in `Tx::close`.
- `Outputs` owns a counted sender of each, 40 bytes apart.
- This matches the callees 0x2310be0, 0x2780660, 0x2cab640, 0x2dfc880 and
  0x2abd2a0 that batches 16 and 17 left open.

## Limits

- All names are descriptive. The 24 bytes between the senders in `Outputs` own
  nothing; their meaning is unknown.
- `Weight` is a separate type here so that the map drop stays out of line, as in
  #115. Whether the node has such a type is not known.
- Five build settings are needed. Two of them add users with `--cfg=more`. This
  steers inlining and says nothing about the node's own crates.
- The receivers of plain buffers 0x5a5cf00 and of tasks 0x5a3b0b0 are bound by
  role and address but not matched. The first has the same bytes as the numbered
  receiver, but the rebuilt function of the right type differs.
- 0x2312aa0 and 0x4358000 equal the map drop, but their step functions belong to
  other map types. They are not registered.
- Functions that another packet registered first are compared here but not
  registered again. `research/byte-windows/fp-consensus.json` lists this
  packet's windows.
- The functions that use the types are stand-ins, not recovered code. Unwind
  tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-18
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
