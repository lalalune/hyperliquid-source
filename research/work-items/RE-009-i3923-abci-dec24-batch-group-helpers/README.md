# RE-009 #3923 · Parallel batch group helpers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: neither the captured
binary nor anything compiled here is run. Question: which source and which unit layout give the two 1,194-byte
rayon helpers behind batch group preparation?

## Result

| Range | Raw equal | Equal outside relocations | Fields |
| --- | ---: | ---: | ---: |
| 0x5b38500..0x5b389aa | 1088/1194 | 1074/1074 | 30 |
| 0x5b3a2d0..0x5b3a77a | 1088/1194 | 1074/1074 | 30 |

Relocation-qualified, not raw-equal. The exception tables are equal too. Both bodies are rayon's
`bridge_producer_consumer::helper`, tagged `vendored-crates`: no first-party credit.

## Observations

- Input is a drained vector of 0x20-byte groups: a batch reference and an owned vector. Output has the same row size
  and is written in place into the reserved part of the result vector.
- Each group goes to a callback that is not inlined, 0x5618890 or 0x5618990. The twins differ in that call and in
  their `in_worker` (0x59ef4b0, 0x59ef1d0) and nowhere else outside relocations.
- Both reach one body for the drop of the remaining groups, 0x5b1b760, although their closure types differ.
- Three messages are referenced: "too many values pushed to consumer", "mid > len" and "assertion failed: index <= len".
  Text and Location agree. Every callee has its own registered window.

## What gave the match

The source is the one in `RE-009-abci-batch-driver`: `into_par_iter().map(..).collect()` with a parallel collect per
group. The unit layout was missing.

- The callback stays a call only at 246 bytes, its size in #115. For that `par_extend` must be inlined into it while
  `collect_with_consumer` is not, so the two must lie in different units.
- The producer, folder and `CollectResult` functions share the unit of the helper; `in_worker` does not.
- Of 600 unit layouts screened with rustc's partitioner, only layouts that meet both conditions match. Others split
  `par_extend` the same way but keep the callback in the helper's unit: 1,500 bytes.

## Inference and limits

- Names are ours. The contents of batch, action and status are stand-ins with the observed sizes and drop glue.
- Corrected on 2026-12-24: the first version of this packet had rows of 0x80 bytes and prior results without a value.
  #115 has 0x90-byte rows (see 0x5b16ef0) and a 20-byte user in an accepted prior result. The helpers do not depend on
  either, so the first version matched as well. Types and closure are now those of
  `RE-009-i3923-abci-dec24-batch-action-helpers`, where the row code itself is matched.
- The callback is not claimed here. The probe's has the right size but not the right bytes.
- The unit count and the ballast modules only move the unit boundary and say nothing about the original.
- Component `abci`, as for the callbacks and drops. No gate changes.

## Reproduce

From the repository root, with rustc 1.95.0, Python 3.12 and pyelftools:

    python3 research/work-items/RE-009-i3923-abci-dec24-batch-group-helpers/verify.py --self-test --rebuild
    python3 -m unittest tests/test_abci_i3923_dec24_batch_group_helpers_115.py

`--rebuild` compiles `probe/` twice in different directories, each with an empty CARGO_HOME, and compares both with
`bodies.bin`. Rayon and its dependencies are path patches to vendored crates in `src/`; `Cargo.lock` has no registry
entry. `--self-test` requires 12 corruption controls to fail for the stated reason. Output:
[offline.log](offline.log).
