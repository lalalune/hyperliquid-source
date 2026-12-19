# RE-001 · L1Map::split_off with a U256 key (two #115 copies) and its ring partition_point

Foundation utilities [#3906](https://github.com/lalalune/hyperliquid-source/issues/3906), worker foundation-p05.
Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

`src/` (MIT) is the `L1Map::split_off` of [RE-009-node115-abci-history-split-off](../RE-009-node115-abci-history-split-off/probe/split.rs)
instantiated for `L1Map<ruint::Uint<256, 4>, Words>` (`Words` = `[u64; 4]`, a layout stand-in), built as a cargo bin
(rustc 1.95.0, opt-level 3, overflow checks, 16 codegen units, thin LTO, tikv-jemallocator, ruint 1.21.1 from
`src/node115-db/vendor`). Four complete #115 FDEs equal the compiled functions outside their relocation fields:

| #115 function | Role | Bytes | Raw equal | Called from |
| --- | --- | ---: | ---: | --- |
| 0x2dd20c0 | `L1Map::split_off` | 1,318 | 1,239 | 0x29a9729 (in 0x29a6b90, evm) |
| 0x4de50a0 | `L1Map::split_off` | 1,318 | 1,245 | 0x5604ab8, 0x5608aa3 (in 0x5601e50, 0x5605ee0, abci) |
| 0x24c4c30 | `VecDeque::partition_point` | 440 | 440 | 0x2dd2174 (in 0x2dd20c0) |
| 0x57f3400 | `VecDeque::partition_point` | 440 | 440 | 0x4de5154 (in 0x4de50a0) |

4 new windows, 3,516 bytes, 3,364 raw equal. The two `partition_point` bodies are sysroot alloc code: they carry the
`rust-alloc` dependency tag and are no first-party credit. They were on rust-alloc part lists; they are registered here
because they are the callees of the solved function.

Callees of `split_off`, compared as complete FDEs outside their own relocation fields (census.json `callees`):

* equal: `calc_split_length` (0x1cd0160, 0x4ca38f0), `partition_point` (above), `Vec::from_iter` (0x234bbe0, 0x5b7c730);
* differ: `btree::split::split_off` (0x1cd0510, 0x4ca4ed0: 2,507 bytes in #115, 3,211 in ours, so ours inlines more) and
  `IntoIter::dying_next` (0x2446970, 0x51de5a0: 938 bytes in #115, 958 in ours). These are not registered here.
* data: the panic text "`at` out of bounds" (18 bytes) and its Location (line 2539, column 9 of
  library/alloc/src/collections/vec_deque/mod.rs) are equal at 0x617363/0x6451d08 and 0x917351/0x649cd88; the
  Location file pointer is a dynamic relocation and not compared.

## What decided the shape

The ring `partition_point` compares keys with a four-limb `cmp`/`sbb` chain on 64-byte rows (`shl 6`), which is
ruint `Uint<256, 4>` `lt` (`algorithms::lt`, a borrowing subtraction). With the key fixed, the value has 32 bytes. The
first build with these types produced every length above; no other variant was tried. The value type is a stand-in:
only its size, alignment and absence of drop glue are evidenced.

## Ownership

`L1Map` is foundation code (`src/node115-base/src/l1_map.rs`); both split_off copies are filed under `foundation` as
RE-009 filed the u64-keyed copies. Callers are evm (0x29a6b90) and abci (0x5601e50, 0x5605ee0).

## Check

`python3 verify.py` rechecks bodies.bin against #115 (target digests, masked compare, three corrupted controls per
window, caller sites, shard equality). `--build` compiles twice and requires the committed census. Output: offline.log.
