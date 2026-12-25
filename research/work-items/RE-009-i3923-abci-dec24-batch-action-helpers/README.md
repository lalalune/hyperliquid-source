# RE-009 #3923 · Parallel batch action helpers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: neither the captured
binary nor anything compiled here is run. Question: which source gives the two 2,552-byte rayon helpers that check
the actions of one batch?

## Result

| Range | Raw equal | Equal outside relocations | Fields |
| --- | ---: | ---: | ---: |
| 0x5b35f80..0x5b36978 | 2429/2552 | 2412/2412 | 35 |
| 0x5b3c230..0x5b3cc28 | 2429/2552 | 2412/2412 | 35 |

Relocation-qualified, not raw-equal. The exception tables are equal too. Both bodies are rayon's
`bridge_producer_consumer::helper` with our closure inlined, tagged `vendored-crates`: no first-party credit.

## Observations

- The input is a slice of 0x168-byte actions zipped with a drained vector of 0x70-byte prior results, then enumerated.
- The output rows have 0x90 bytes: action reference at 0, index at 0x10, result at 0x20. The index and the result
  are one nested value, because the result is 16-byte aligned and the index is not next to the action.
- A prior result with tag 0x1a2 holds a 20-byte user. Only then is the check called, with the output slot, the action,
  the state and a pointer to that user. Any other tag is an error, which is moved to the output unchanged.
- The twins differ in the check they call (0x5921480, 0x5921e20) and in `in_worker` (0x59eeb70, 0x59ee070),
  and nowhere else outside relocations.

## What gave the match

- The closure must hold a reference to the reference to the state, as in #115. Here the state is wrapped in a small
  `Copy` type that is passed by value.
- The check must be seen to only read the user. Then the compiler passes the user inside the iterator item and keeps
  that item in memory. With an opaque check it makes a copy.
- The drop of a status must look like it could keep the pointer it gets. In #115 tag 0x160 hands an inner pointer to
  another function, 0x5b20920. Without such a variant the stores to the row under construction are moved out of the
  loop and the loop is rotated a second time.
- The closure lies outside the codegen unit of the helper. So does the split of the zip producer, which stays a call.

## Inference and limits

- Names are ours. The contents of action, status and signed result are stand-ins with the observed sizes, tags and
  drop behaviour. The real status has many more variants.
- The two checks are open functions and are not claimed. They have no registered window; the verifier only requires
  that the call reaches the start of an FDE.
- Registered labels call 0x5b1a720 "zip", 0x5b194d0 "enumerate", 0x5b19220 "map iterator" and 0x5b1f380 "zip iterator".
  By their role here they are the enumerate producer, the zip producer, the zip iterator and the map iterator. Those
  windows are not changed.
- The unit count and the ballast modules only move unit boundaries and say nothing about the original.
- Component `abci`, as for the callees. No gate changes.

## Reproduce

From the repository root, with rustc 1.95.0, Python 3.12 and pyelftools:

    python3 research/work-items/RE-009-i3923-abci-dec24-batch-action-helpers/verify.py --self-test --rebuild
    python3 -m unittest tests/test_abci_i3923_dec24_batch_action_helpers_115.py

`--rebuild` compiles `probe/` twice in different directories, each with an empty CARGO_HOME, and compares both with
`bodies.bin`. Rayon and its dependencies are path patches to vendored crates in `src/`; `Cargo.lock` has no registry
entry. `--self-test` requires 12 corruption controls to fail for the stated reason. Output:
[offline.log](offline.log).
