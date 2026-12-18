# RE-001: Serialize of the line-writer record {blockNumber, index} (0x5b57620, 278 B)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `foundation` (owner table: the only caller is the line writer 0x50e32a0, already matched by
[RE-012-node115-tuple-line-writers](../RE-012-node115-tuple-line-writers/README.md)). No gate change.

## Observations

- 0x5b57620 writes `{`, then two `serialize_entry` calls (0x5077210) with the keys "blockNumber" (0x93e70c, 11 B)
  and "index" (0x93e2a0, 5 B), returns `serde_json::Error::syntax` (GOT 0x64e0b08) for the raw-value compound
  state, and writes `}`. The record is `pairs::Place` of that packet's probe:
  `#[serde(rename_all = "camelCase")] struct Place { block_number: u64, index: u64 }`.
- Built from that probe (serde 1.0.229, serde_json 1.0.154, rustc 1.95.0, release, ThinLTO) with
  `-Z mutable-noalias=no` (needs `RUSTC_BOOTSTRAP=1`), the function is 278 B and all 250 non-relocation bytes
  equal the target. The 7 relocation fields resolve to equal key strings and to registered callees
  (`offline.log`).
- With the default flags the same source gives 284 B (negative control in `offline.log`). The only
  difference is that the target stores both `len += 1` updates as `inc qword ptr [vec + 0x10]` after reloading
  the length, where the default build keeps the length in a register.

## Inferences and limits

- The flag is a build device, not a claim about how #115 was built: in a scratch build the six writers that
  the RE-012 packet matches with default flags no longer match with it. Why #115 lost the no-alias fact for
  this one instance is unknown.
- The same symptom (length reloaded after each byte store) blocks the serde_json PrettyFormatter function
  0x5ab7510; that is untested with this flag.
- The body is unlinked; operands are read from #115 and compared, not placed.

## Reproduce

    (cd research/work-items/RE-001-node115-place-serialize && sha256sum -c MANIFEST.sha256)
    python3 -B research/work-items/RE-001-node115-place-serialize/rebuild.py --check
    python3 -B research/work-items/RE-001-node115-place-serialize/rebuild.py --rebuild
    python3 -B research/work-items/RE-001-node115-place-serialize/rebuild.py --negatives
