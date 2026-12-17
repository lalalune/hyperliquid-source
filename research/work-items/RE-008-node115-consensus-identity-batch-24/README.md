# RE-008 · #3926 · Payload serializer and timeout certificate

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which bytes does a consensus signature cover, and how does the node build and check a
timeout certificate? What source compiles to that?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
5,084 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Functions](source/node.rs) with [the types they use](source/rules.rs)
and [the byte sink](source/sink.rs), [comparison](records.json), [unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, private keys, chain data or networking.

## Findings

Seven whole #115 FDEs, 5,084 bytes, are equal outside relocation fields and equal
in full after S + A - P.

| Function | Bytes |
|---|---:|
| 0x4dbf950, build a signature map from entries | 289 |
| 0x59504c0, drop the remaining signed timeouts | 121 |
| 0x59615d0, collect signature entries in place | 777 |
| 0x5823db0, serialize a signed payload | 1,073 |
| 0x5960010, build a timeout certificate | 881 |
| 0x5960390, check a timeout certificate | 1,304 |
| 0x5b2e330, keep the last entry of equal signers | 639 |

- The serializer runs twice. The first pass counts bytes and the second fills a vector of
  that capacity. One tag byte, 0 to 4, comes before the block, vote, timeout, status or peer body.
- A certificate check reads the stakes for word +0x40 of the high certificate, then requires
  in order: every signer has stake (tag 0x2c with the address), at least one signature
  (0x08), the highest signed round equals the high certificate's and is below the timeout
  round (0x0b), a quorum (0x08), a valid high certificate. Signatures are checked last, in parallel.
- A new certificate takes the high certificate with the greatest round, the last one on ties.
  No timeouts give no certificate.
- Entries are sorted by signer. Of entries with equal signers the **last** is kept: the
  comparison swaps each equal pair before the later one is dropped. Up to 64 entries stay in
  a ring and more go into a tree.
- The crate's [certificate check](../../../src/node115-consensus/src/tc_verify.rs),
  [certificate builder](../../../src/node115-consensus/src/round_progression.rs) and
  [payload bytes](../../../src/node115-consensus/src/wire_codec.rs) already had these orders,
  tags and the last-entry rule. This batch adds compiled evidence and does not change them.

The verifier also compares both jump tables entry by entry and the panic location's path,
line and column. Three one-line edits must each break a match: the sink in the node crate,
`assemble` without `#[cold]`, and keeping the first of equal entries.

## Limits

- The bodies of blocks, votes, timeouts and statuses, stakes, quorum, the high certificate
  check and the parallel signature check are stand-ins. Only their arguments, results and
  addresses are compared.
- Callees 0x4dffc40 (collect signers), 0x4da8e80 (split entries), 0x595bc40 (quorum) and
  0x5945290 (drop a slice of timeouts) have no registered comparison. They are bound by
  address and role only.
- `step` wraps the tree iterator's `next`, which #115 calls directly at 0x51354a0. In a crate
  this small the compiler would otherwise inline it.
- The byte sink is a crate of its own, and `#[cold]` keeps `build` private to its unit. Both
  are needed for these bytes. The node's own source need not be arranged this way.
- 0x4dbf950 has 12 siblings of similar shape for other value types. They are not covered.
- Names are descriptive. Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-24
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
