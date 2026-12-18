# RE-005 #3912 · LiquidateAction in the upper tagged MessagePack dispatchers

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 551dc9806b. Static comparison of two first-party writers.
No executable under comparison ran. Addresses are ELF VAs.

## Observation and inference

The [dispatcher operands](../RE-005-i3912-action-rmp-fields/operands.tsv)
at offset 7143 from 0x4d84400 and 0x4d86d80 select the borrowed and owned
writers below for Action tag 10. In the first writer, 0x51a6335 tests
the mode byte at serializer +11. It writes four entries including the
tag, selecting map or array length. The two Address inputs are at +32
and +52 (0x51a63ed, 0x51a643b). The comparison at 0x51a6489 selects
Isolated for first qword 0x8000000000000002 and Cross otherwise.
Isolated emits asset, Cross emits liquidator_to_assets. The owned writer
tests mode at +27 and reads the same addresses at 0x51a6b60 and
0x51a6bca. It compares the request at 0x51a6c8b. The key Isolated
is immediate at 0x51a6cd8. In both writers errors from key writes and
nested address writers are checked before advancing (e.g. 0x51a63de,
0x51a640c and 0x51a6bbf). No assertion about invalid enum values,
decoding or liquidation business logic.

## Rebuild

The [Rust patch](candidate.patch) inlines the two request variants,
uses the repository's Address and map types and adds unrelated callers
of the same field types to retain key arguments. [build.py](build.py)
changes only the disposable rmp-serde 1.3.0 copy to mark the primary
serialize_newtype_struct inline(never). This models the observed shared
call and makes no claim about original source annotations. Keeping the
default inlining emits 877 and 1486 bytes with the hex calls inlined
into the parent path instead of the two Address helper calls. A separate
temporary-directory experiment produced 820 and 1335 bytes with a
specialized 123-byte reserve helper. Use the fixed staging path below.
Reproduction at other absolute paths remains unverified.

| Buffer | Complete .text FDE | Unlinked equal | Outside fields | Placed equal |
| --- | --- | ---: | ---: | ---: |
| Borrowed | 0x51a6310..0x51a6644 | 727 | 708/708 | 820/820 |
| Owned | 0x51a6ad0..0x51a7096 | 1389 | 1366/1366 | 1478/1478 |

Two distinct STT_FUNC bodies. Two clean builds agree on both binaries
and [comparison.json](comparison.json). Both FDEs have 16 matching
decoded CFI rows and no LSDA on either side. Placement predicts all 2,298
bytes across the two functions. No helper or twin credit.

[liquidate.py](liquidate.py) hides both FDEs from lookup and fills
both with zero and then FF. The predictions agree. Each function has
28 four-byte compiler placeholders, PC32 data or PLT32 calls, addend
-4. Apply S - P - 4 to [unlinked.bin](unlinked.bin) with no masks on
[bodies.bin](bodies.bin). Each individual +8 destination shift, both
one-byte truncations and both first-opcode flips fail.

* Intersect compiled literals (including the shared Address data
  symbol) with RIP references from 0x51a6650, 0x51a70a0 and 0x5194630.
* Search .text FDEs from 0x4d00000 by helper size, fixed bytes and
  checkable nested data. The 219-byte Address helpers both match.
  The string writer shared with 0x51a2f70 or 0x51a1970 distinguishes
  0x52f7bf0 from 0x52f15d0. The owned witness also selects reserve
  0x5963a10. The two map field helpers match uniquely at 0x5271730
  and 0x52719d0.
* Three borrowed rmp helpers differ in size. Use the registered
  dependency symbol and calls from 0x51a2f70 for map and array lengths
  and write_str. The two asset helpers each compile to 124 bytes
  against 134. Among registered SerializeStructVariant field writers
  using the witness's calls, require a dword load into edx from [r15].
  The selected 0x526e630 and 0x526ee70 differ from the byte loads at
  0x526f3f0 and 0x5270ff0. [offline.log](offline.log) lists source and
  target lengths, fixed match and rejected candidate VAs in decimal.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
GNU patch, binutils 2.42 and rustc/Cargo 1.95.0. Use fresh output paths
and leave work/stop7-model free. The RE-010-i3912-action-serializers-rmp0814
shared harness uses its own Cargo.lock, --release --offline --locked,
x86_64-unknown-linux-gnu, ThinLTO, overflow checks, opt-level 3,
16 codegen units and save-temps.

```sh
P=research/work-items/RE-005-i3912-liquidate-rmp
python3 "$P/liquidate.py" work/stable9-a --build
python3 "$P/liquidate.py" work/stable9-b --build
python3 "$P/liquidate.py" work/stable9-control --build --control
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/liquidate.py" work/stable9-a --register
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

No gate change. Next isolate the 10-byte asset-helper gap by keeping
the field value as a pointer across codegen units. Nested relocations,
the five differing helpers, panic and allocation paths, vtables, global
data placement, encoded unwind and the component denominator remain open.

## Registration

The registry uses [compiler output](unlinked.bin) and the original ELF
relocations in [comparison.json](comparison.json). Both measured functions
qualify outside relocation fields and differ in raw bytes. Predictions in [bodies.bin](bodies.bin) use other #115 addresses
and serve only as diagnostics. No gate change.
