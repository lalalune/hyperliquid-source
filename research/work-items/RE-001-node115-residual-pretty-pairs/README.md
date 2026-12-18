# RE-001 #3929 · SpotInfo and exchange version pretty JSON writers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1ea4c907f5. Can a shared serializer strategy reproduce these two
different unassigned S3 extents with the first field passed as one call?

## Evidence

ELF VAs with text offsets VA − 0x1000. Ends are exclusive.

* ABCI 0x3c434c0–0x3c43775. The parent at 0x3c43ae0 loads
  `spot_infos` at 0x3c43b31 and calls 0x4645480 at 0x3c43b43.
  That function calls the writer at 0x464561f. It passes `tokens`,
  length 6 and record base to 0x464b6d0 at 0x3c43529 and tests
  the result for failure. Call 0x3c43553 passes `deploy_time` to
  0x4713ba0. The record pointer advances by 16 at 0x3c43563.
  The same parent key, field order and offsets support ABCI allocation
  alongside [the other SpotMeta JSON writer](../RE-001-node115-residual-spot-json/README.md)
  and [MessagePack](../RE-001-node115-residual-spot-infos/README.md).
  The 764-byte writer handles the first key separately.
* Exchange 0x2c678e0–0x2c67b95. The registered [ExchangeAbciParams](../RE-010-i3919-exchange-remaining-relocations/comparison.json)
  writer 0x2c68690 calls 0x2ce46a0 at 0x2c688fb. It passes `vpv`
  through the jump at 0x2ce46b4 to 0x25a4e00. Calls at 0x25a4f08
  and 0x2564d0d reach 0x2564920 and this writer respectively.
  The `version` field at +12 goes to 0x2595b00, then `time` uses
  the base. The first helper tests a byte at 0x2595b4a. Zero
  selects a literal null write at 0x2595b9a. The other path advances
  by one and passes 20 bytes and a 42-byte buffer to 0x2630fd0 at
  0x2595b77. This supports an optional 20-byte value. Its precise
  meaning and the original type names are unknown.

## Comparison

[pretty.rs](pretty.rs) uses a separate generic first field function
and exposes it as a compilation root to keep the key dynamic. The
token pair models the observed space before deploy_time. The version
probe uses the RE-004 hex routine. Original attributes, token encoding
and build settings remain unknown. Without the separate root the
compiler specialized the key and produced 677 bytes for SpotInfo.
Derive alone with two words gave 748. A u32 version produced 727
bytes and failed to account for the null branch.

Two builds reproduce the same [two distinct symbols](bodies.bin).
Both complete FDEs qualify with zero raw-equal functions.

| Writer | Bytes | Raw equal | Equal outside RELA | First field helper lengths, probe / node | Time helper lengths |
| --- | ---: | ---: | ---: | ---: | ---: |
| SpotInfo | 693 | 625 | 617/617 | 264 / 1143 | 433 / 323 |
| Version | 693 | 617 | 617/617 | 102 / 273 | 433 / 316 |

Each has eight PLT32, six PC32 and five GOTPCREL operands of four bytes
with addend −4. [comparison.json](comparison.json) records all destinations,
dynamic slots, literals, callers, raw differences, helper comparisons
and unwind checks. Source paths for serde_json ser.rs differ in length
(83 vs 59). Coordinates agree at 664:42, 2022:9 and 2032:9. FDE bytes
from +12 agree with no LSDA. Replay permits compiler symbol suffixes
and CIE distance changes. A one-byte start shift, truncation and
individual low-bit flips at every offset must fail.

Key and growth helpers agree outside relocations. The existing
[action serializer comparison](../RE-010-alt-action-serializers/comparison.json)
places a serialize_entry instantiation at 0x2595b00. The exchange
caller establishes another use of it. The time helpers at 0x4592eb0
and 0x2506190 have existing dependency placements. The local probe
lengths above describe only the present compilation. No helper credit.
Next test the pair and optional value formatters inlined into the field
writers. Helper, data, vtable, unwind and whole-ELF closure remain open.
Static only. No gate change.

## Replay

Linux x86-64 repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, Rust/Cargo 1.95.0 (59807616e, LLVM 22.1.2).
Offline RE-006 orderbook-twap-writers lock, opt-level 3, checked
overflow, ThinLTO and 16 codegen units.

```sh
p=research/work-items/RE-001-node115-residual-pretty-pairs
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i15o work/i15p; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "$d"
done
# Registration after review
python3 "$p/check.py" work/i15o --register
make catalogue
make verify catalogue-check
```
