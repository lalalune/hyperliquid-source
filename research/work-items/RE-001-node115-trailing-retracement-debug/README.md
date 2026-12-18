# RE-001 #3929 · Trigger order, retracement, price and size Debug

Linux AMD64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 38d9142afe. All addresses are ELF virtual addresses.
Which market goes with each of the two trailing stop formatters?

## Evidence

| TrailingStopOrder | retracement vtable | Pct or Px FDE | price FDE | four-byte market |
| --- | --- | --- | --- | --- |
| 0x5a2c0b0 | 0x64bac30 | 0x5a2d860..0x5a2da64 | 0x57d13a0..0x57d1467 | Spot at 0x45a114 |
| 0x5a2ea20 | 0x64babf0 | 0x5a2d330..0x5a2d534 | 0x57d1470..0x57d1537 | Perp at 0x45a0d0 |

The [parent model](../RE-007-node115-stream-e2-debug-byte-matches/main.rs)
left retracement opaque. Both parents pass a reference to the field at
+0xb8, with name at 0x93c555 and the respective reference vtable.
The RELATIVE addend at +24 selects the inner formatter. It reads a tag
and uses the +8 payload. Tag 1 prints Px and dispatches to the matching
price in both compact and indented output. The other arm prints Pct and
calls the same [Decibps formatter](../RE-001-node115-l1shared-high-rates/README.md)
at 0x53d4ce0. The PadAdapter method slots at 0x64078f8 +24/+32/+40 are
resolved individually.

The price body uses the two bytes Px at 0x93619f and formatting argument
streams at 0x433a2e and 0x43df9a. The closing parenthesis is at 0x9361a1.
Each calls core::fmt::write twice via 0x64df6f0. The market string
descriptor at 0x64b0ad0 or 0x64b0ac0 has length four. The native
RELATIVE addend and the compiler's absolute data relocation select the
same bytes. This determines the market without relying on address order.

### Static or trailing orders and size formatting

The two outer order formatters are also in the empty S3 set. Tag 2
takes the Static arm with a reference at +8. The other arm passes the
original address to Trailing. In each compiled TrailingStopOrder the
relocation at +49 identifies the retracement vtable. The verifier
follows its method back to the exact inner symbol, then follows the
price method through to the market string. The tag layout is consistent
with an unused inner enum discriminant. Nominal order types remain
inferred. Both 224-byte TriggerOrder children and both 165-byte
TrailingStopOrder children agree outside their own fields. They are
already registered and receive no new credit.

| Reference slot | Outer order FDE | Static child | Trailing child |
| --- | --- | --- | --- |
| 0x64a17e8 | 0x59409d0..0x5940bd4 | 0x5a2c190 | 0x5a2ea20 |
| 0x64a1848 | 0x5940e10..0x5941014 | 0x5a2ece0 | 0x5a2c0b0 |

The 199-byte size formatters at 0x57d0ce0..0x57d0da7 (Perp)
and 0x57d0db0..0x57d0e77 (Spot) use the same market descriptors.
References at 0x59413ad and 0x594063d respectively load their addresses.
The string changes to Sz at 0x9361a2. At +74 the reference changes
from PC32 for the price display to GOTPCREL for the standard u64
Display function, with 0x64e0a98 resolving to 0x1689420.

## Implementation and results

[i17price.rs](i17price.rs) uses independent Rust Debug implementations
and derived enums. The inferred renderings include
`Px(Px(123, Spot))`, `Px(Px(123, Perp))` and `Pct(Decibps(123))`.
The sample number illustrates formatting only. No inference about price
scale, order execution or zero acceptance is intended. NonZeroU64 is a
probe choice based on the unsigned display helper. The source layout
and type names remain unknown.

The four 516-byte action-wire windows each match 460/460 outside
14 fields, with 462 raw for each retracement and 466 raw for each
outer order. The four 199-byte windows each match 167 raw and 163/163
outside nine fields. These implement market-specific price and size formatting
and are allocated to assets under the fixed-point quantity scope.
These first-party impls are inlined into reference Debug adapters.
The shared formatter machinery and other helpers receive no separate
credit. An initial single generic enum produced 874 bytes with price
formatting inlined. A plain u64 display wrapper yielded 249 against
254 bytes. Separate concrete enums and a nonzero word give two distinct
compiler symbols per pair. Each pair has identical unlinked bytes.
All eight exchanges of the linked assignments are rejected.

[records.json](records.json) records full FDEs, symbols, hashes, raw
differences and the four-byte PC32, PLT32 and GOTPCREL fields. All
destinations are checked. The replay rejects a low-bit flip at every
position and a truncation per FDE. Helper checks cover the full
19-byte string display, 254-byte numeric display and 296-byte Decibps
Debug outside their own operands. Those operands and the concrete
writer remain open. The matches do not establish a unique owner for
the shared numeric display code. No LSDA occurs on the eight FDEs.
Full CFI and integrated ELF identity remain open. No gate change.

## Reproduce

Linux x86-64, Python 3.12 with Capstone and pyelftools, rustc 1.95.0.
ThinLTO uses 16 units with checked overflow and a no-op linker.
No probe or captured node execution. Initial capture used --record and
--register before make catalogue.

```sh
set -eu
p=research/work-items/RE-001-node115-trailing-retracement-debug
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/retracement-a work/retracement-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
objdump -d -Mintel --start-address=0x5a2c0b0 --stop-address=0x5a2c160 artifacts/node/115/hl-node
```

Next trace the retracement constructors to determine permissible price values.
