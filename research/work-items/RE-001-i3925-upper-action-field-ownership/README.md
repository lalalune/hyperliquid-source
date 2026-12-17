# RE-001 #3925: upper-address open field serializers

Component allocation: vaults, worker vaults-3925-b, starts >= 0x3800000.
Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline: `b0a24774a4`. Static observations only; no captured execution.

This supplement resolves the wire labels of the three upper-address `open`
rows in the [owner ledger](../RE-001-i3925-vaults-owner-ledger/ledger.tsv).
It preserves that historical ledger and does not change component gates or
register byte comparisons.

| FDE start | Bytes | Parent call site | Immediately preceding wire label | Payload callee |
| --- | ---: | --- | --- | --- |
| 0x4e0c590 | 558 | 0x4d8f3d4 | delayed | 0x4e0f640 |
| 0x4e0e2d0 | 190 | 0x4d8ee9d | setGlobal | 0x527ab30 |
| 0x4e0eeb0 | 190 | 0x4d8f0c8 | liquidation | 0x52abd30 |

All coordinates are ELF virtual addresses. The parent is the complete
4,600-byte FDE [0x4d8ead0, 0x4d8fcc8). Its labels are assembled with immediate
stores; a RIP-relative string scan misses them. The verifier decodes the stores,
including overlapping stores in `delayed` and `liquidation`, and binds each label
to the following direct call. It checks each child extent against actual
`.eh_frame` records and each payload destination against an FDE start.
The parent also emits `order`, `createSubAccount` and `governanceProposal`.
The delayed child emits `data` and `delayedUntil` (see the target disassembly).

The full-.text rel32/RELATIVE-slot xref scan finds exactly the one named direct
caller for each child and no RELATIVE data slot pointing to them. It does not
exclude computed calls. Raw xref output is retained in `callers.log`; complete
parent and child disassembly is retained, with GNU objdump's nearest exported
symbol annotation left untouched (that annotation is not a function name).

Inference: these are action-enum payload serialization fields, making action-wire
an appropriate ownership lead. They should not enter a vault-type denominator
merely because their addresses fall among vaults serializers. The precise
original enum/type/module and transitive payload semantics remain unresolved.
This narrows three open ownership questions (938 B); it does not establish a
closed vaults denominator or migrate these unregistered functions into another
component's byte credit.

## Reproduce and evidence

From the repository root:

```sh
python3 -B research/work-items/RE-001-i3925-upper-action-field-ownership/verify.py --builds
make fde-index
python3 research/work-items/RE-001-i3925-vaults-owner-ledger/callers.py 4e0c590 4e0e2d0 4e0eeb0
make verify test catalogue-check
make reproduce
```

`verify.py` authenticates the target, pins parent and child body hashes, checks
all three labels/call sites/payload edges, and rejects 15 controls: shifted starts,
changed extents, altered labels, wrong payload callees, and corrupted call
operands. It inspects registry interval overlaps before and after the check.
There are no new registrations. `--builds` runs two independent clean
`cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml`
builds using temporary target directories. These are regression checks of the
existing library, **not** evidence of equivalence for these three serializers.
No new Rust implementation, normalized operands, relocation credit, or source
build match is claimed. New evidence/verifier code is MIT.

Results and repository-check limitations are in `validation.md` and `offline.log`.
Next: reconstruct the typed payload serializers with every literal and callee
bound before claiming byte credit; finish the remaining vault-body ownership
questions before proposing a full denominator. Identity remains false (3/4 gates).
