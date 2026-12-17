# RE-009 · abci: rmp_serde derive(Serialize) body for a struct { mptc: AtomicU64, ptc: AtomicU64 } (0x276ee60, 0x36cb410, 0x5b065e0; 3 x 276 B)

Status: **matches** at relocation qualification, three windows, 828 B. Each copy: 244 of 244 non-relocation bytes equal,
eight 4-byte fields (six calls, two key literals) bound. Raw log: [offline.log](offline.log).

## Observations (node 115)

- Two copies in two codegen units. `0x276ee60` (writers `0x25e7670`, `0x25e7940`, `0x25e8750`, `0x25e9c70`; keys at `0x45a030`,
  `0x5f7198`) is reached by a tail jump from abci window `0x2ce84f0` (`0x2ce852c`). `0x5b065e0` (writers `0x57ce100`, `0x57ceba0`,
  `0x57cf860`, `0x57d00b0`; keys at `0x45a030`, `0x93eb4e`) is called from abci window `0x5673f30` (`0x5673f6c`).
- The body writes the map or array header, then per field the key (`mptc`, `ptc`) and the value via rmp `write_uint`. Each
  value is loaded from the struct after its key write, not hoisted above the calls.

## Source (probe/app/src/main.rs)

The HardQuorum packet workspace plus `pub mod pc { #[derive(Serialize)] pub struct Ptc { mptc: AtomicU64, ptc: AtomicU64 } }` and three caller
structs `Pw0`..`Pw2`. serde serializes an AtomicU64 by a relaxed load and `serialize_u64`.

## Controls (built, not relocation-qualified)

| Change | Body size |
| --- | --- |
| plain u64 fields | 274 B (first load hoisted above the key write) |
| ptc as AtomicU32 | 276 B |

## Inferences and unknowns

- Inference: the node fields are atomics (or another interior-mutable 8-byte integer read through serde as u64). Plain
  u64 cannot give the node's load placement in this probe. The struct name is not observed; `Ptc` is a placeholder.
- Third copy `0x36cb410` is called from `0x3d2f630` (92 B), called from the unregistered `0x3c13960`, called from abci
  window `0x422ed40`. record.py walks each caller chain and requires every path to end in an abci window.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-atomic-ptc-rmp-serialize/record.py --out /tmp/ptrec
    python3 research/work-items/RE-009-node115-abci-atomic-ptc-rmp-serialize/register.py
    python3 -m pytest -q tests/test_abci_atomic_ptc_rmp_serialize_115.py
