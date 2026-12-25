# RE-004 (#3908): order status from fills, perp 0x5a22c10 and spot 0x5a22910

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.

| #115 extent | bytes | raw-equal | in relocation fields | other differences | earlier candidate |
| --- | --- | --- | --- | --- | --- |
| 0x5a22910..0x5a22c0b (spot) | 763 | 715 | 60 | 0 | 780 B |
| 0x5a22c10..0x5a22ef0 (perp) | 736 | 694 | 52 | 0 | 749 B |

Both replace the extent-mismatch candidates of `RE-004-i3908-p02v-assets-near-miss-extents` under the same window ids. Raw-equal
counts include bytes of relocation fields that happen to be equal. The bodies are unlinked: relocation fields are masked in the
comparison, and their destinations are read from #115. 19 constants behind relocations are compared as well: the 256-entry power
table, the integer-to-double pairs and the panic Locations (line, column, file name) `perp_meta.rs:163:38`, `:287:28`,
`spot_meta.rs:119:33`, `:590:25`, `:1055:9` and `qtys/mod.rs:831:1`, `:833:1`.

## Observed

- Input: a vector of fill rows (0x278 bytes perp, 0x288 bytes spot), a word at +0x38 and 17 bytes at +0x40; second argument is
  the asset table. The rows are added up with alerting additions; another asset number, size above notional or size 0 ends the
  sum without a result.
- Output: tag 0 with the 17 bytes at +1, total size +0x18, average price +0x20 and the word at +0x28, or tag 1 with the 17
  bytes at +1 and the word at +0x18.
- The store at +0x18 is shared by both results (`movq xmm0, r9` turns the integer into the double that is stored).

## What closed the difference

1. The function that adds up the fills is not inlined before ThinLTO. Only then is there one two-way branch on its result, and
   LLVM moves the two +0x18 stores into one block. The harness puts it into a crate of its own; in the node it is probably in
   another codegen unit of l1. #115 also holds out-of-line copies of such a sum (0x22f0280, 0x5afb3b0).
2. Price and size conversion are methods of the asset table that are also inlined only at ThinLTO, so each division follows its
   own conversion.
3. Variant field order is total size, average price, oid, cloid; the 17 bytes are an `Option<[u8; 16]>` read before the sum.
4. Spot: both token numbers are copied out of the pair before the first token lookup, and the lookup is out of line until ThinLTO.

The names (`Status`, `Filled`, `Resting`, `oid`, `cloid`) are inferred from the public order status shape, not observed here.
The crate split is a build device. Several other source shapes give the same bytes, so the exact source form is not proved.

## Reproduce

```sh
python3 -B research/work-items/RE-004-node115-fill-status/verify.py --rebuild --self-test
python3 -B tools/run_tests.py --only tests/test_fill_status_115.py
```

`offline.log` is the recorded run. No gate changes.
