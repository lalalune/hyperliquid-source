# RE-001-node115-chain-decoder-owners: identify three same-shape decoder windows

- Component ID: action-wire, constants and exchange (issue #11362)
- Target release and full SHA-256: Linux x86-64 hl-node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: analysis began at `3e8dd86817f96dbd5e05c6c8482e79d35f1ff76c` and was replayed at `ac908aa9d3e83fbe34f5bd79c3866ecd06d0e998`; the deserializer comparison is `RE-010-alt-action-deserializers`, whose replay was reproduced before this review
- Claim status: direct static observation for call destinations, relocated string pointers and variant text; ownership follows the function-owner convention that derived code belongs to its identified type
- Scope included and excluded: only `0x23c1930`, `0x268fe60` and `0x2690710`. No other same-shape copy, inventory, implementation or acceptance gate is claimed.

## Question and result

The owner table proposed moving all three windows labelled `Deserialize for Chain` from action-wire to constants. That proposal used the label, but all three outer bodies compare against the same independently authored `Chain` body. The shared body proves only a four-unit-variant shape.

Following offset 22 in each outer body reaches its specialized `variant_seed`. Following that callee's offsets 119/238 and 142/172 reaches its `visit_str` and `visit_bytes` implementations. The `visit_str` PC-relative data operand names a four-entry relocated `{pointer, length}` table. Reading those pointers in the authenticated target gives:

| Outer ELF VA | Variant text | Identified type | Review result |
| --- | --- | --- | --- |
| `0x23c1930` | accelerated, constitutional, ecosystem, electoral | `ProposalCategory` | Move to staking (corrected 2026-12-25, see below) |
| `0x268fe60` | Local, Sandbox, Testnet, Mainnet | `Chain` | Move to constants; retain the label |
| `0x2690710` | borrow, supply, repay, withdraw | `BoleOperation` | Move to exchange; correct the label |

Correction, 2026-12-25: this packet first called the type of `0x23c1930` `GovCategory` and kept it in action-wire. That name came from the comparison harness.
The target has no such text. [RE-001-node115-unit-enum-type-ties](../RE-001-node115-unit-enum-type-ties/README.md) ties the list to `enum ProposalCategory`,
so the window moves to staking.

Thus only one of the three proposed moves to constants holds. `records.json` retains every call destination, literal-table cell, string VA, length, body hash and registry transition. `target.objdump.txt` and `target-relocations.txt` retain the raw static observations.

## Reproduce

Python 3.12.3 and GNU binutils 2.42 on Linux x86-64. Addresses are original ELF virtual addresses. `verify.py` maps file-backed `PT_LOAD` segments, decodes signed PC-relative operands and parses `R_X86_64_RELATIVE` entries. It does not run the captured node or any captured code.

```sh
make verify
python3 research/work-items/RE-010-alt-action-deserializers/rebuild.py
python3 research/work-items/RE-001-node115-chain-decoder-owners/verify.py
python3 -m unittest tests.test_chain_decoder_owners_115
(cd research/work-items/RE-001-node115-chain-decoder-owners && sha256sum -c MANIFEST.sha256)
```

Regenerate the machine-readable observation only after an intentional input change:

```sh
python3 research/work-items/RE-001-node115-chain-decoder-owners/verify.py --write
```

The deserializer replay at the current reference commit reported 9,438 functions, 9,151,646 bytes, 30,843 checked operands and 8,454,563 raw-equal bytes. Those are the pre-existing comparison's totals, not new coverage from this owner review.

## Evidence and controls

- All three outer FDE extents are 643 bytes and their target hashes equal the registered hashes.
- All three use one shared outer comparison source whose symbol names `Chain`. This is the negative control: identical shape-compatible source does not identify the target type.
- The specialized visitors instead identify three different types and three different four-string tables. The visitor comparison records have basis `literals`.
- The registry changes preserve IDs, extents, target/source bodies, source kinds, evidence pointers and relocation records. Only owner fields and two labels change.
- `moved-windows.tsv` retains all three old action-wire/`Deserialize for Chain` assignments so component- or label-sensitive replays can reconstruct their inputs.

## Implementation and comparison

No new Rust implementation and no new byte window are introduced. Existing source and target bytes are unchanged. No raw/normalized comparison denominator is added. The owner registry is regenerated after the reviewed corrections, and `make catalogue` regenerates component allocation tables.

## Results and limitations

All three component assignments move (the third after the correction above); two labels are corrected. No full-scope acceptance gate is requested. This packet does not prove original source names beyond the observed serde type and variant strings, does not close any component inventory, and does not review the other same-shape copies still carrying `Chain` labels.

Next question: apply this callee-and-literal method to the remaining same-shape `Chain`-labelled copies, without assuming that their outer body establishes type identity.
