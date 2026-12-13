# RE-002 node #115 RocksDB tree search lengths

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This is a correction to the prefix-tie branch of the [tree search model](../RE-001-tree-find-5d4ec40-115/) at `20b46436c6ef8b5f886f7d3d4c4d961f7324bbcf`. The [RocksDB compiler match](../RE-002-node115-rocksdb-snappy-source-link/) attributes `node115-vendor-5d4ec40` to the libstdc++ `_Rb_tree::find` instantiation in `4d429ab1cb2d8f8b-db_impl.o`. The verifier checks the 243-byte FDE [0x5d4ec40, 0x5d4ed33), every raw byte of the retained link, and the two memcmp references. This adds no matched bytes.

Both sites take the unsigned minimum length. A zero minimum or tied memcmp reaches a wrapping 64-bit subtraction. A fresh CMP overwrites the SUB flags before the signed branch at each site.

* At 0x5d4eca4, subtract search length from stored length. The walk compares the wrapped result to +2147483648 (zero-extended r13d) using JGE and then to −2147483649 using JLE. Within the int32 range, TEST EAX and JS use bit 31.
* At 0x5d4ecfa, subtract candidate length from search length. The recheck compares the result to +2147483647 using JG and then −2147483648 using JL. Within the int32 range, TEST EAX and CMOVS use bit 31.

The model now interprets the wrapped qword as signed. With a zero minimum, (2⁶⁴−1, 0) yields −1 and the reverse yields +1. For (0, 2⁶³), the wrapped result is negative despite the original signed comparison. For (2³¹, 0), the qword is positive despite bit 31. These are synthetic length controls for the helper. No validity of such live strings is assumed. Ordinary stored strings, early mismatches and the missing-byte guard retain their behavior. Only the direction of comparison is observable outside the int32 range.

## Replay

Run from the repository root after applying the model and test changes.

```sh
p=research/work-items/RE-002-node115-rocksdb-tree-lengths
python3 -B "$p/verify.py"
python3 -B tests/test_tree_find_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline run](offline.log) records the original 58 checks, the added regression failing on the old model, and all 73 checks passing on the correction. Separate CMP flag calculations for both sites agree on 104 tied-prefix pairs (208 decisions). Ordering by unsigned lengths disagrees 44 times, reusing the original SUB signed flags disagrees 12 times and testing only bit 31 disagrees 43 times. All target analysis is static.
