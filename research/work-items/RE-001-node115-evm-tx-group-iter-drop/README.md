# RE-001 · vec::IntoIter drop over groups of EVM transaction rows (three node #115 copies)

Foundation utilities [#3906](https://github.com/lalalune/hyperliquid-source/issues/3906), worker foundation-p05.
Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

`probe/` (MIT; the workspace of [RE-001-i3917-bridge-retain-predicates](../RE-001-i3917-bridge-retain-predicates/)
with a new `ret/src/lib.rs`) builds `<vec::IntoIter<([u64; 3], Vec<Row>)> as Drop>::drop`, where `Row` is 352 bytes:
16 plain bytes, then a 336-byte part whose drop stays out of line. The compiled function is 426 bytes and equals three
complete node #115 FDEs outside its relocation fields:

| node #115 function | Bytes | Raw equal | Element drop it calls | Callers |
| --- | ---: | ---: | --- | --- |
| 0x2826870 | 426 | 386 | 0x23001a0 (rethp TransactionSigned drop) | 0x1c5b96e 0x1d41021 0x22c4352 0x22c43f1 |
| 0x3d63250 | 426 | 388 | 0x3d85960 (drop_in_place TransactionSigned) | 0x34aa96e 0x357f800 0x3d774f2 0x3d77591 |
| 0x59d5460 | 426 | 395 | 0x5b11010 (copy of 0x3d85960) | 0x4c30ece 0x4cea101 0x5ada792 0x5ada831 |

3 new windows, 1,278 bytes, 1,169 raw equal; two builds give the same body (offline.log). This is upstream alloc code
instantiated for an EVM type: the windows carry component `evm` and the `rust-alloc` dependency tag, not first-party credit.

## What is and is not shown

* Observed: the iterator walks 48-byte items (division by 48 through `0xaaaaaaaaaaaaaaab`); each item holds a `Vec` at
  +0x18 (capacity, pointer, length) of 0x160-byte rows; for each row it calls one out-of-line drop on the field at
  +0x10, then frees the row buffer and finally the item buffer with `_rjem_sdallocx`. The 352-byte stride agrees with the
  signed transaction rows of [RE-001-node115-evm-pool-prune](../RE-001-node115-evm-pool-prune/).
* The types are stand-ins: our element drop is a `Drop` impl kept out of line, so it differs from the three TransactionSigned
  drops (census.json `callees`). The unwind-path drop of one item, `drop_in_place::<([u64; 3], Vec<Row>)>`, equals
  0x277a460, 0x3d55930 and 0x594ceb0; 0x3d55930 and 0x594ceb0 were already registered by other packets and 0x277a460 is
  left unregistered here (a copy of that shape).
* The callers are core and alloc glue (owners.tsv `unknown` for all three functions).

## Check

`python3 verify.py` rechecks bodies.bin against node #115 (target digests, caller sites, masked compare, three
corrupted controls per window, shard equality). `--build` compiles `probe/` twice (rustc 1.95.0, opt-level 3,
overflow checks, 16 codegen units, thin LTO, CARGO_INCREMENTAL=0) and requires the committed census.
