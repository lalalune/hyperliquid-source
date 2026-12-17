# RE-008 · #3926 · Payload hashing, block checks and timeout admission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
What exactly does the node hash when it signs a consensus message, and what does a
signed block or timeout have to pass? What source compiles to that?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
4,121 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Functions](source/node.rs) with [the types they use](source/rules.rs),
[comparison](records.json), [unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, private keys, chain data or networking.

## Findings

Nine whole #115 FDEs, 4,121 bytes, are equal outside relocation fields and equal
in full after S + A - P.

| Function | Bytes |
|---|---:|
| 0x2786a20, admit a signed timeout | 823 |
| 0x57e1e70, drop an encoding error | 67 |
| 0x57e8970, check a signed block | 597 |
| 0x57e8d40, hash a signed payload | 831 |
| 0x59d6b80, check the rules of a block | 1,323 |
| 0x5829820, format an address | 120 |
| 0x5829aa0, format a flag | 120 |
| 0x5829fa0, format a block hash | 120 |
| 0x582a120, format a round | 120 |

- The digest is Keccak-256 (rate 136, delimiter 1) of `Hyperliquid Consensus Payload`
  followed by the serialized payload. If serialization fails, the error is dropped and
  the domain string alone is hashed. No failure is reported to the caller.
- The time serialization takes is measured and then not used.
- The serialization error has eight variants. Its layout is consistent with bincode 2's
  `EncodeError`: a string in tag 3, an I/O error in tag 5 and a boxed time in tag 7.
- A block with the wrong proposer is logged before tag 0x0d is returned. The log has the
  block hash, round, both addresses and `validator_set_is_final`. That flag is set when the
  validator set round is below the larger of word +0x20 plus 2,000 and word +0x60 plus 201 in
  the validator histories, the second argument.
- Timeout admission checks the stakes, signature (tag 1), hardfork pair (tag 0) and
  certificate round below the timeout round (tag 0x0a), then the certificate itself.
- The crate's [admission](../../../src/node115-consensus/src/admission.rs) and
  [block rules](../../../src/node115-consensus/src/block_rules.rs) already had these orders
  and tags. This batch adds compiled evidence and does not change them.

The verifier also compares what the operands point to: the domain string, the log
message, both format templates, every jump table entry and the writer table's layout
and functions.

## Limits

- Serializer, sponge, recovery, stakes, proposer and certificate checks are stand-ins.
  Only their arguments, results and addresses are compared.
- The serializer 0x5823db0, proposer 0x595cb30, timeout certificate check 0x5960390 and
  log sink 0x150b310 have no registered comparison. They are bound by address and role only.
- The log call's path, line and column are checked in #115. The model is another file, so
  its own location record differs and is not compared.
- Set insertion 0x51d28d0 is called through a local function. In a crate this small the
  compiler would otherwise inline it.
- `#[cold]` on `parent_round` keeps it away from the MIR inliner. The block rules need this,
  and the verifier checks that they do not reproduce without it. The node's own source need
  not have the attribute.
- The four formatters have equal code. The block rules say which one prints which value.
- Names are descriptive. Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-23
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
