# RE-008 · #3926 · Drop of a boxed outbound message

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Batch 16](../RE-008-node115-consensus-identity-batch-16/README.md) to
[batch 18](../RE-008-node115-consensus-identity-batch-18/README.md) laid out the consensus
messages. One drop used only by the mempool task 0x2e098e0 was still open.

## Findings

0x2e00890..0x2e009f9, 361 bytes, is `drop_in_place::<Box<Outbound>>`: a 400-byte heap value with the enum drop
inlined. The whole FDE is equal outside relocation fields and equal in full after S + A - P.

- It dispatches through the six-entry table 0x61603c. The arms are, in order: shared buffer, timeout
  certificate (0x2df8f70), header with its parent (0x2dfc290), nothing, quorum certificate, status
  (0x2dfc880). This is the variant order of `Outbound` from batch 16, whose bare drop is another copy.
- Callers: 0x2e110ab in 0x2e098e0 and the tail jump 0x2df928d in 0x2df91e0.

## Limits

- All names are descriptive.
- The functions that use the types are stand-ins that keep the drops out of line. Unwind tables were not compared.
- Negative result: 0x2df91e0 (334 bytes, called from 0x2e098e0 only) is the drop of the batch 16 `Task` with
  the 432-byte rows inlined and `Box<Outbound>` out of line. No build with 1 to 16 codegen units gave that
  split; rustc keeps `Vec<Committed>::drop` as its own function (167 or 478 bytes). It is not registered.

## Evidence

[Message types](source/messages.rs), [channel users](source/channels.rs), [comparison](records.json),
[unlinked bodies](rebuilt.hex), [offline log](validation.txt) with two fresh builds and 361 corruption
controls. No captured execution, chain data or networking.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-boxed-outbound-drop
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
```
