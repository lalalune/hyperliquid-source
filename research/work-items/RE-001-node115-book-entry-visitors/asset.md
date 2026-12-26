# RE-001 #3929 · Which market does each Book reader serve?

Orderbook, vendored-crates dependency. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference e558ef9e57044b574eaedf34351c5647cdc0fb97. Static ELF VAs.

The [entry comparison](README.md) left the asset readers open. The
[wrapper study](../RE-006-book-orders-2f49330/README.md) assigned the
markets by incoming calls. The [parent comparison](../RE-005-node115-serialization-unit-partitions/README.md)
used one market model for both. Here the fifth sequence element independently
distinguishes the parents, even though their map arms share a numeric reader.

| Book | Map call | Sequence call | 17-byte tail stub | Four bytes passed |
|---|---|---|---|---|
| 0x1adb670 | 0x1adbe67 | 0x1add49b | 0x2406080 | Perp at 0x45a0d0 |
| 0x1b68ce0 | 0x1b694d7 | 0x1b6ab0b | 0x2d3b990 | Spot at 0x45a114 |

## Observations

Offsets below apply to both 13,855-byte FDEs.

* The table at +0x27c (0x55afdc or 0x583950) dispatches index 4 to
  +0x371 by signed dword addition. A nonzero stack word at +0x38
  branches to +0x28a5. The duplicate and missing arms load the same
  five bytes at 0x5c9c08 (`asset`) at +0x290a and +0x1cf8.
  The map call at +0x7f7 saves its payload from stack +0x298 at
  +0x3b0. Tag 9 sets the presence word to 1 and resumes the loop.
* After the BookOrders call at +0x1a30 the length check against 4
  leads to +0x1e20 on inequality. The call there precedes the length
  check against 5. Each stub sets RDX to the indicated literal and
  ECX to 4, then jumps to 0x17d0760. The length test against ten
  branches directly to 0x17d078b, bypassing the name comparison.
  At 0x17d0876 the same slot as the map call, 0x64dfeb0, resolves
  through R_X86_64_RELATIVE to 0x14b7aa0.
* For a fresh positive fixint, both paths advance the input cursor
  by one, decrement the remaining length, set EDX to zero and pass
  the byte in ECX. At 0x14b7ba6 the reader zero-extends CL, writes a
  qword at result +8 and jumps to the tag-9 store at 0x14b7d0e.
  The newtype reader forwards both fields. The sequence arm saves the
  qword from stack +0x3f8 at +0x118.
* The two assembly sites (+0x2160 and +0x2d24) load the respective
  saved words and write stack +0x650. Relative to the 0x120-byte
  record at stack +0x540, this places the asset at **+0x110**.
  The map arm copies the whole record to stack +0x690. The sequence
  arm copies the suffix starting at +0x568 to +0x6b8, then copies the
  assembled record to +0x290. The common output copy is also 0x120.

## Inference and limits

The newtype names corroborate the Perp and Spot assignment, while
the shared scalar path gives no evidence of a market-specific range
check here. These are selected basic blocks and data references.
Intervening paths, other markers, the Rust source type and downstream
asset validation remain outside this proof. No new byte or gate credit.

## Reproduce

From the repository root on macOS arm64 with Python 3.14.5, Capstone 5.0.7 in x86-64 detail mode and the local artifact.
The tests flip individual bytes in memory after identity verification,
including dispatch entries, market names, numeric calls and output offsets.

```sh
p=research/work-items/RE-001-node115-book-entry-visitors
python3 -B "$p/asset.py" | diff -u "$p/asset.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_book_asset_115.py
```
