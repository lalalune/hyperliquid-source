# RE-008 · #3926 · Map construction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
How does consensus code turn a list of entries into one of its maps, and what happens
to entries with equal keys? Does one Rust function explain every copy?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
5,184 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Functions](source/node.rs) with [the types they use](source/rules.rs),
[comparison](records.json), [unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, private keys, chain data or networking.

## Findings

One generic function and its `Vec::dedup_by` closure reproduce 17 whole #115 FDEs,
5,184 bytes, equal outside relocation fields and equal in full after S + A - P.

Six of them, 1,786 bytes, are registered under consensus. A function that names the source
file calls each constructor, and each constructor calls its dedup:

| Used from | Constructor | Dedup |
|---|---|---|
| `node/src/consensus/state.rs`, 0x2e1b6b0 | 0x2db0090 | 0x2318720 |
| `node/src/consensus/node_ips.rs`, 0x5b2b150 | 0x4dbfa80 | 0x5b2e870 |
| `node/src/consensus/validator_set.rs`, 0x595cb30 | 0x4dc0200 | 0x5b2d1d0 |

The other 11 are compared here and **not registered**, because their callers are in other or
unidentified code: 0x2318520, 0x2dafd30, 0x3cc5980, 0x3cc5bd0, 0x3cc5ef0, 0x3d99000, 0x3d9a120,
0x4dbf230, 0x4dbfe90, 0x4dbffc0, 0x4dc0330. Their owners can register them from this packet.

- Entries are sorted by key with a stable sort. The **last** of equal keys is kept.
- Up to 64 entries stay in a ring, shrunk to fit. More go into a tree.
- Keys are 20-byte addresses with values of 4, 8 or 12, 16 or 20, and 72 or 76 bytes, in entries of
  24, 32, 40 and 96 bytes. One more entry type has an eight-byte key and 32 more bytes.
- The entries built for `node_ips.rs` are an address and four more bytes. That fits an IPv4
  address, which is an inference from the file name.

The verifier also requires each dedup, shrink and insertion sort the model calls to have the
size of its #115 counterpart. Keeping the first of equal entries must change every dedup's size.

## Limits

- Value types are stand-ins. `u32` and `[u8; 4]` give the same code, so field types are open.
- Copies with equal code share one model instance. Their key and value types can differ,
  and their sort and tree callees do.
- Tree construction and the merge sort are bound by address and role only.
- `#[cold]` keeps the constructor private to its unit, as in
  [batch 24](../RE-008-node115-consensus-identity-batch-24/README.md).
- Names are descriptive. Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-25
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
