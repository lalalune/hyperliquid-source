# RE-009 · abci: rmp_serde derive(Serialize) body for HardQuorum { q: f64, i: f64 } (0x2757cd0, 0x58dcc10; 2 x 275 B)

Status: **matches** at relocation qualification, two windows, 550 B. Each copy: 243 of 243 non-relocation bytes equal,
eight 4-byte fields (six calls, two key literals) bound. Raw log: [offline.log](offline.log).

## Observations (node 115)

- Two copies of one function in two codegen units. `0x2757cd0` calls rmp writers `0x25e7670` (map header),
  `0x25e7940` (array header), `0x25e8750` (str), `0x25e85a0` (f64) and reads keys at `0x5f6f1f` ("q") and `0x5f6f20` ("i").
  `0x58dcc10` calls `0x57ce100`, `0x57ceba0`, `0x57cf860`, `0x4e380c0` with keys at `0x937fb9` / `0x937fba`.
- Each copy has five direct call sites. Three per copy sit in registered abci vote-tracker serializer windows
  (`0x28a8c20`, `0x28a90f0`, `0x28a9370` / `0x5371910`, `0x5372990`, `0x53730f0`), right after they write the key `hsc`,
  between the fields `name` and `i`. The other two per copy (`0x275d09f`, `0x28a6cdc` / `0x518cb3f`, `0x53707cc`) are in unregistered functions.
- Field names and types match VoteTrackerInner { name, hsc: P, i } and HardQuorum { q: f64, i: f64 } in the
  RE-008-alt-vote-trackers harness.

## Source (probe/app/src/main.rs)

The L1Map<Address, u64> serialize_field workspace plus `pub mod hq { #[derive(Serialize)] pub struct HardQuorum { q: f64, i: f64 } }`
and eight structs `Vt0`..`Vt7` (name: String, hsc: HardQuorum, i: L1Map<Address, u64>). Both node copies are compared with the one probe body.

## Controls

| Change | Result |
| --- | --- |
| field i declared as f32 | 275 B, not relocation-qualified |
| HardQuorum declared in the callers module | no out-of-line rmp body (inlined into the Vt serializers) |

## Inferences and unknowns

- Inference: in the node, HardQuorum::serialize lives in a different codegen unit from the vote-tracker serializers, so
  ThinLTO does not import it and it stays out of line. The probe gets the same effect with a separate module. The real module layout is not observed.
- The four unregistered call sites are not examined here.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-hard-quorum-rmp-serialize/record.py --out /tmp/hqrec
    python3 research/work-items/RE-009-node115-abci-hard-quorum-rmp-serialize/register.py
    python3 -m pytest -q tests/test_abci_hard_quorum_rmp_serialize_115.py
