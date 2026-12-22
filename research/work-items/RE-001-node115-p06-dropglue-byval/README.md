# RE-001: node 115 L1Map result drop glue with a by-value io::Error drop (#3906)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log)
or in the `summary` and `records` of [windows.json](windows.json).

## Question

Several uncompared `drop_in_place` functions near 0x3d06000 are within a few instructions of the
`Result<L1Map<K, V>, serde_json::Error>` drops of RE-002-node115-l1map-result-drop-glue (best mnemonic
similarity 0.95 to 0.99). What is the remaining difference, and does rustc 1.95.0 produce them?

## Observations

- In these functions the call to `drop_in_place::<std::io::Error>` (0x3d09c10 for the 0x3d0 band) passes the
  tagged error pointer by value (`mov rdi, [rbx+8]`), and that callee tests `edi` directly. The RE-002 bodies pass
  the field address (`lea rdi, [rbx+8]`) because that harness takes the address of `drop_in_place::<std::io::Error>`.
- The harness here is the RE-002 harness with one change in `harness/gen.py`: the address of
  `drop_in_place::<std::io::Error>` is no longer taken, so LLVM promotes its argument. `harness/spec.py` is
  the RE-002 type list plus `L1<u64, O<n, w>>` for n = 5, 12, 16.
- `match.py --match` (the RE-002 matcher, with its own window prefix and shard) compares every uncompared FDE of 40
  bytes or more with every compiled body of its length, with the same reference checks (imports, allocator, jump
  tables, `io::Error` drop family, `dying_next` node sizes). Result: 9 windows, 3,391 bytes equal outside the
  four-byte relocation fields, 3,103 bytes raw-equal, 7 distinct bodies, 0 refused. Four more extents
  (0x3f25470, 0x3f32660, 0x3f37010; 0x3f1de30) match the same way but were registered first by
  node115-json-row-result-drops and node115-fees-referrer-results and are left to those entries.
- Row strides in the 0x3d0 band: 0x30, 0x68 and 0x88 (`u64` key and a 40, 96 or 128 byte value). The row-slice and
  IntoIter drops they call are registered under bridge vote-tracker labels, which suggests vote or signature row
  maps; that is not established here.

## Inference and limits

- The types are layout stand-ins (`Droppable<[u64; n]>` is a row with an opaque destructor). Offsets, row sizes and
  the error type are established; names and payload types are not.
- Relocation fields are masked and no linked image is claimed. The row, slice and IntoIter drops these functions
  call are not compared by this packet.
- The windows are compiler-generated and tagged `rust-core`. `foundation` is the research allocation, not
  first-party credit. No gate changes.

## Reproduce

```sh
DROPGLUE_OUT=$TMPDIR/dgw python3 research/work-items/RE-001-node115-p06-dropglue-byval/match.py --build --match --check
python3 tools/run_tests.py --only test_node115_p06_dropglue_byval.py
```
