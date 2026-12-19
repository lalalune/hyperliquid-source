# RE-001 · drop glue of L1Map rmp results with the io::Error argument promoted (#3906)

Target: Linux x86-64 hl-node #115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only. Every number below is in offline.log or in windows.json.

## Observations

| Function | Bytes | Raw-equal | Layout type (stand-in) |
|---|---:|---:|---|
| 0x1893af0 | 375 | 341 | `Result<L1Map<i64,Droppable<[u64; 10]>>,rmp_serde Error>` |
| 0x189c530 | 387 | 353 | `Result<L1Map<i64,Droppable<[u64; 9]>>,rmp_serde Error>` |
| 0x189cfb0 | 387 | 353 | `Result<L1Map<i64,Droppable<[u64; 9]>>,rmp_serde Error>` |
| 0x4870780 | 387 | 353 | `Result<L1Map<i64,Droppable<[u64; 9]>>,rmp_serde Error>` |
| 0x4871200 | 387 | 353 | `Result<L1Map<i64,Droppable<[u64; 9]>>,rmp_serde Error>` |

- The five functions are `drop_in_place::<Result<L1Map<K, V>, rmp_serde::decode::Error>>` with the map drop
  inlined: the ring arm calls one row-slice drop up to three times, the tree arm calls `IntoIter::drop`, and the
  error arm tail-calls `drop_in_place::<std::io::Error>` (0x189e140). Rows are 0x58 bytes (0x1893af0) or 0x50 bytes
  (the four others). Callers: the rmp `any_inner` map readers 0x1bca080, 0x1a01950, 0x1a517b0, 0x499d510, 0x4beb540
  (2,073 B each, text "a map or a sequence of tuples", "duplicate key").
- In #115 these copies load the `io::Error` representation and pass it by value (`mov rdi, qword ptr [rdi + 0x10]`
  before the tail jump), while the windows of RE-002-node115-l1map-result-drop-glue pass its address
  (`add rdi, 0x10`). The harness here is the generator of that packet with one change: `harness/gen.py` no longer
  takes the address of `drop_in_place::<std::io::Error>`, so LLVM promotes its argument. `harness/spec.py` lists
  only the 12 result types tried here.
- Every byte outside the relocation fields is equal. `match.py` checks each reference (allocator, P< import, jump
  table, registered callee family, `dying_next` node sizes) as in the source packet and refused none.

## Negative control

With the address of `drop_in_place::<std::io::Error>` taken again (the setting of the source packet), the same
spec matches none of the five (`offline.log`, the section before `--check`).

## Inference and limits

- The types are layout stand-ins: `Droppable<[u64; n]>` rows have another destructor than #115, so only the
  result drops are matched, not the row drops they call. `agreeing_types` counts the stand-ins with the same code.
  Key and value types, names and owners are not identified.
- Registered as `foundation` with dependency `rust-core` (compiler drop glue). Relocation fields are masked and no
  linked image is claimed.

## Reproduce

    DROPGLUE_OUT=BUILD python3 research/work-items/RE-001-node115-l1map-result-drops-p02/match.py --build --match --check
    python3 tools/run_tests.py --only test_l1map_result_drops_p02_115.py
