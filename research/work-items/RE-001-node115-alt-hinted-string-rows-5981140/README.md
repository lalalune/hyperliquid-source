# RE-001: MessagePack readers of two maps from a text to an integer, second copies: 0x5981140, 0x5987bc0

Node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; nothing is linked or run.

| Function | Bytes | Raw-equal | Fields | Row value |
| --- | ---: | ---: | ---: | --- |
| `0x5981140` | 814 | 755 | 17 | `Unvalidated<u64>` |
| `0x5987bc0` | 838 | 779 | 17 | `Unvalidated<u32>` |

Both equal the build in every byte outside the fields, in the unwind program and in the exception table. Every field has one bound address.

## Question

RE-001-node115-foundation-rows-hinted-second-copy left `0x5981140` open: 14 bytes differed, because the node loads the deserializer before
it stores the length 0 of the new row vector. Unit counts and import limits did not change that. What does?

## Answer

The step that sizes the memory for the rows returns only the memory (pointer and capacity), not a finished vector, and it is inlined only
after the import between units. The reader then adds the length itself. Measured with 16 units; the rest of the harness was the same:

| Sizing step in another module than the reader | Differing bytes, `0x5981140` / `0x5987bc0` |
| --- | ---: |
| returns a `Vec` | 14 / 14 |
| returns a struct with the `Vec`, which has its own `push` | 14 / 14 |
| takes the number of rows, returns a `Vec` | 293 / 309 |
| none: `Vec::with_capacity` in the reader | 279 / 295 |
| returns pointer and capacity in a struct | 0 / 0 |
| returns `Box<[MaybeUninit<Row>]>` (used here) | 0 / 0 |

So the bytes show where the length is added. They do not show which of the last two forms, or which other one, the node's source has.

## Harness

- `map/src/buffer.rs` is the sizing step, `map/src/read.rs` the reader. The map itself is `state_map_b` of RE-001-node115-foundation-l1-map-serde-visitors.
- `rows/` has the row types and a function that appends a row, so that `RawVec::grow_one` is reached through a slot, as in the node.
- The first copies are `0x3759c90` and `0x3751d30` (RE-001-node115-foundation-unvalidated-integer-rows), which store the constant 0 as the capacity.

## Unknowns

- `records.json` lists under `referents` how far each callee is shown. The key and value readers, `from_unique_rows` and `grow_one` have other
  sizes here; their addresses rest on the place of the call.
- Type names are inferred. "Unvalidated" is a string in the node.
- `0x596c600`, `0x5970900`, `0x5973d20` and `0x59835f0`, readers in the same range with 20-byte keys, are not solved by this form: with
  `EvmUserState` rows 19 bytes differ, a rotation of three key bytes between registers. Unit counts 1 to 8, 16, 32 and 64 did not help.
- No component gate changes, no claim about a linked image.

## Replay

    HLM_TARGET=<scratch> python3 -B research/work-items/RE-001-node115-alt-hinted-string-rows-5981140/verify.py --rebuild --controls

`offline.log` is the output of two builds in separate empty directories, each with an empty `CARGO_HOME`. `Cargo.lock` has no registry entry.
