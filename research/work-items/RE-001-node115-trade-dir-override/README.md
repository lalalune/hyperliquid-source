# RE-001 #3929 · TradeAuxEvent direction override in compact JSON

Component orderbook. Linux x86-64 hl-node #115 at artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 8601f561946621fd1df781ba9520b7454db3a17d. One initially
blank-attribution S3 extent. All addresses below are ELF VAs, ends exclusive.

## Observations

The [order writer walk](../RE-001-node115-l1-order-writers/crossings.tsv)
leads from the registered TradeAuxEvent writer 0x51cb3e0 through a call at
0x51cb523 to 0x5209c10. The latter loads the 18 bytes `trade_dir_override`
from 0x91fb1d, then tail-jumps at 0x5209c24 to 0x5089750. The map entry
writer tail-jumps at 0x508980a to 0x5a25f90. These edges and the key
identify the field independently of the compiled match.

The full .text FDE [0x5a25f90, 0x5a26732) reads one tag byte, advances
the pointer one byte and dispatches through 0x938df4. The branch for tag
10 reads a second byte and dispatches through 0x938e20. The 15 signed
offsets in [records.json](records.json) agree with the two compiler tables
after applying their PC32 relocations relative to the respective bases.
Every entry lands on a decoded instruction boundary.

| Tag | JSON variant |
| --- | --- |
| 0 | Na |
| 1, 2 | LiquidatedCross, LiquidatedIsolated with a Side payload |
| 3, 4 | Settlement, AutoDeleveraging |
| 5, 6 | NetChildVaultPositions, LiquidatedMarket |
| 7, 8, 9 | SpotDustConversion, BoleBackstopLiquidation, BolePartialLiquidation |
| 10 | OutcomeUserAction with SplitOutcome, MergeOutcome, NegateOutcome or MergeQuestion (0 through 3) |

The unit variants emit quoted names. The payload arms emit a single-key
object. Side at 0x57d3b20 writes B or A. Rust names and the assignment
of B to Bid and A to Ask are inferred. This is a serializer over valid
discriminants. It supplies no invalid-input decoder behavior.

## Comparison

Two builds agree on [the compiler section](objects.bin) and the complete
comparison record. 1,767/1,954 bytes agree raw, 1,766/1,766 outside the
47 four-byte relocation fields. No other masks. The 17 PC32 data references
cover the two dispatch tables and 15 literal strings. The inner table uses
addend +40 and all other fields use -4. The 30 PLT32 calls resolve to
Side once, escaping four times and reserve 25 times. [check.py](check.py)
checks all destinations, helper bodies, GOT slots, escape table and hex
alphabet. The 217, 552 and 142 byte helpers agree outside their own
relocations and receive no new credit. The writer has no LSDA. Twelve
interpreted CFI rows agree with only the PC made relative to the function
start and whitespace normalized.

Flipping the low bit in each body byte, truncating the body and flipping
the low bit in each table byte gives 2,015 rejected controls. A probe
with derived Side in the same module produced 1,477 bytes. Outlining
Side there produced 1,930. Placing that implementation in a separate
module produced the full match. These are probe decisions. The target's
crate partition, final link, physical unwind encoding, allocator and
transitive helper closure remain open. No gate change. Next check the
other TradeAuxEvent fields against the same compact writer specialization.

## Replay

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and GNU readelf 2.42.
The MIT checker adapts the [compact status comparison](../RE-001-node115-exchange-json-status/).
[build.sh](build.sh) uses the existing locked RE-006 orderbook TWAP
harness dependencies offline, opt-level 3, overflow checks, 16 codegen
units, ThinLTO and saved compiler objects. No target or probe execution.
Initial capture used --record, then --register and make catalogue.

```sh
set -e
p=research/work-items/RE-001-node115-trade-dir-override
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/trade-dir-a work/trade-dir-b; do
    python3 -B "$p/check.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
