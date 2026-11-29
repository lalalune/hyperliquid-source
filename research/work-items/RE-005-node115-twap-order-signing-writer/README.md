# RE-005: map the node #115 `twapOrder` signing writer fields

- Component: `serialization` / RE-005.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Related: [#3912, Action wire and signing](https://github.com/lalalune/hyperliquid-source/issues/3912).
- Claim status: static observations about the two writer bodies, their input
  offsets, map key references, helper call edges and FDE extents. This packet
  does not emulate either writer.

## Finding

The `0xaa` signing-dispatch arm is traced to writer `0x3c20f20` by the separate
[#7926 packet](https://github.com/lalalune/hyperliquid-source/pull/7926). This
packet traces the selected writer's ordinary nested `twap` fields and compares
them with the different action-wire copy `0x3c213c0`, previously mapped by
[#4383](https://github.com/lalalune/hyperliquid-source/pull/4383) and
`RE-010-node115-twap-action-wire`.

Both bodies read these fields from the input record passed in `r14`:

| Encoded key | Input record field | Static evidence |
| --- | --- | --- |
| `a` | u32 at `+0x48` | `mov r12d,[r14+0x48]` / `mov r13d,[r14+0x48]` |
| `b` | byte at `+0x4c` | zero-extended byte load |
| `s` | input pointer at `+0x38`, passed to formatter `0x41c57f0` | pointer load and direct helper call |
| `r` | byte at `+0x4d` | zero-extended byte load |
| `m` | qword at `+0x40` | qword load, retained across the formatter call, then passed to the unsigned writer |
| `t` | byte at `+0x4e` | zero-extended byte load |
| `details` | forwarded input record and writer | signing copy calls `0x3c4b7f0`; action-wire copy calls `0x3c4baf0` |

The signing writer's map-key references occur in the order `a`, `b`, `s`, `r`,
`m`, `t`, then `details`. The first six fields use the same record offsets and
key labels as the action-wire copy. This is a static layout correspondence;
different writer implementations and different details callees mean it is not
an instruction-equivalence or runtime-behavior claim. The action-level
`type: twapOrder` handoff is established separately by #7926.

## Evidence and limits

The verifier checks the pinned ELF identity, the serializer-to-dispatcher call,
the `0xaa` jump-table entry, the direct handoff to `0x3c20f20`, exact
`.eh_frame` extents and body hashes for both writer copies and their details
helpers. It also checks instruction anchors for the input loads, direct call
targets, field-label bytes and the signing writer's ordered RIP-relative label
references. Its mutation self-test flips seven anchors and requires rejection.

No full nested `details` implementation is reconstructed here. The packet does
not establish input validity, buffer bytes, the signing preimage, suffix
selection, Keccak output, result tags, caller values or runtime reachability.
Those claims require additional evidence. No component gate is requested.

Reproduce from the repository root:

```sh
python3 tools/twap_order_signing_writer_115.py
python3 tools/twap_order_signing_writer_115.py --self-test
sha256sum -c research/work-items/RE-005-node115-twap-order-signing-writer/MANIFEST.sha256
```

The verifier reads the captured ELF as data; it does not run or emulate it.
