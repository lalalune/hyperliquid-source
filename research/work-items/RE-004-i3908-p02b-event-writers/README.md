# RE-004 (`#3908`) p02b: two event writers of node #115

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was read, never run. No acceptance gate changes.

## Question

Can the remaining small writers that use the event sink at state offset `0x798` be reproduced from
independently written Rust?

## Result

Partial: two of the writers that were tried, 833 bytes, 774 raw-equal, no difference outside relocation fields.
Two others were tried and are not claimed (see Limits). Bytes per function are in [offline.log](offline.log).

| Function | Bytes | Component | What it does |
| --- | --- | --- | --- |
| `0x51fb310` | 394 | assets | if the sink is open, sends one event made of a list of 20-byte users and a 0xb0-byte body, with time and hash |
| `0x51fc8f0` | 439 | exchange | passes 72-byte rows to an optional consumer (`0x50fde50`), then, if the sink is open, converts them and sends them with a zero hash |

Both end in the send function `0x51ca4e0`, which the registered writers of packet `RE-004-i3908-b12` also use.

## How the owners were chosen

`0x51fb310` has 25 callers, among them the registered withdraw functions `0x537d340` and `0x5479b60`, so it is
put under assets. `0x51fc8f0` has one caller, `0x54a9c70`, which refers to `exchange/begin_block.rs`.

## Modelling assumptions

- All names are invented. The meaning of the ledger body and of the 72-byte rows is not established.
- Padding and the owned parts of the body, the rows and the two optional state members are stand-ins with the
  observed sizes. The event enum only has the variants needed for the observed tags.
- `0x50fde50` is modelled as a call that can panic. Without that, the second landing pad is missing.
- Functions marked as a boundary in the source only have the observed signature. Their bodies are not claimed.

## Limits

Relocation fields are masked in the comparison. `census.py --operands` prints, for every masked field, the
compiled symbol and the place that #115 refers to. These were read, not matched automatically.

`0x51fc3e0` (494 B) and `0x51fcd30` (917 B) were tried and not reproduced. They are not claimed, and their
attempts are not part of this packet.

## Replay

    python3 research/work-items/RE-004-i3908-p02b-event-writers/census.py --verify --rebuild
    python3 -m unittest -v tests.test_assets_p02_packets_115
