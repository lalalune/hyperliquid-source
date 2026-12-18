# RE-006 #3915 · Pairing the OrderCore, BookOrder, TrailingStopOrder, WaitingTwap and TwapSchedule readers

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base bf7b68e049 plus the link support and static comparator in
RE-006-book-readers-31f1170. Can we connect the copies of each
reader to the same market as their price visitor and account for all
their relocation fields?

## Evidence

ELF VAs. Each compared extent runs from the indicated start up to but
excluding start plus the column's byte length. Price and trigger callees
are witnesses. All other columns are complete FDEs. The last column
is the TrailingStopOrder byte-sequence visitor.

| Inferred | WaitingTwap 6442 | TwapTrigger | Px reader | OrderCore 8783 | TrailingStopOrder 6091 | BookOrder 8731 | Visitor 915 |
|---|---|---|---|---|---|---|---|
| Perp | 0x18cd4f0 | 0x1b3c0d0 | 0x17f3ed0 | 0x19c5200 | 0x19879b0 | 0x1c1ae90 | 0x184e7e0 |
| Spot | 0x1c2f940 | 0x18c4df0 | 0x17c0230 | 0x1abd6f0 | 0x1bdfae0 | 0x1b63470 | 0x184eb80 |
| Spot | 0x32b51b0 | 0x31e6fe0 | 0x2f54900 | 0x32642d0 | 0x30c99e0 | 0x3190d40 | 0x2fd5850 |
| Perp | 0x33bcfd0 | 0x3356f80 | 0x2f629c0 | 0x32c1970 | 0x304a010 | 0x3226a70 | 0x2fd54b0 |
| Spot | 0x4925b20 | 0x4af1510 | 0x47b9640 | 0x4b4e780 | 0x4b8b2c0 | 0x492fdf0 | 0x48264d0 |
| Perp | 0x4bbe170 | 0x49cba40 | 0x4795890 | 0x4a73e70 | 0x4bbc9a0 | 0x4c12390 | 0x4826130 |


The following additional FDEs are reached by the groups above. The
sequence columns are visitors over bytes. WaitingTwap calls TwapSchedule
at +0x4ea and +0x10a7. Its call at +0x69a, OrderCore at +0xb60,
BookOrder at +0xef6 and TwapSchedule at +0x92a select these visitors.

| Market | WaitingTwap parent | Core seq 1959 | Order seq 1649 | Waiting seq 776 | Schedule 4905 | Schedule seq 1065 |
|---|---|---|---|---|---|---|
| Perp | 0x18cd4f0 | 0x18332e0 | 0x1831e30 | 0x18471a0 | 0x1abb2f0 | 0x184a810 |
| Spot | 0x1c2f940 | 0x1832b30 | 0x18324b0 | 0x18474b0 | 0x1a255a0 | 0x184a3e0 |
| Spot | 0x32b51b0 | 0x2fb9580 | 0x2fb8750 | 0x2fcde60 | 0x32c8460 | 0x2fd1040 |
| Perp | 0x33bcfd0 | 0x2fb8dd0 | 0x2fb80d0 | 0x2fcdb50 | 0x3397bc0 | 0x2fd0c10 |
| Spot | 0x4925b20 | 0x480b510 | 0x480a060 | 0x481f370 | 0x4a0da80 | unmatched |
| Perp | 0x4bbe170 | 0x480ad60 | 0x480a6e0 | 0x481f680 | 0x48f8db0 | 0x4821da0 |

The addresses in incoming.txt are caller start, instruction VA and
destination. Capstone checks all 113 direct calls, including 59 within
this set. Beyond-lane VAs are edge witnesses only. These references
came from a scan for rel32 displacements in .text followed by decoding
from the containing unwind start. No indirect caller census is claimed.

RE-006-open-orders-1a90990/paths.txt supplies the WaitingTwap market
inference. Both calls at +0x4a7 and +0x1065 reach the same trigger.
Its +0x614 price call identifies exactly one OrderCore (+0x53a) and
one TrailingStopOrder (+0x377) in this set. The latter calls that
OrderCore twice (+0x43d and +0xedf) and its byte visitor once (+0xe4b).
One BookOrder calls that same OrderCore at +0x5d1. Both OrderCore
calls at +0x332 and +0x1525 reach Relationships, shared by each pair.

The six indirect call slots distinguish the groups consistently in
three regions. The offsets below name displacement fields.

| Reader | Offset | Spot | Perp |
|---|---|---|---|
| TwapTrigger | +0xab | 0x64e28f0 | 0x64e41b8 |
| WaitingTwap | +0xac | 0x64e4b40 | 0x64e2960 |
| OrderCore | +0xb8 | 0x64e3d40 | 0x64e3300 |
| TrailingStopOrder | +0xb8 | 0x64e48a0 | 0x64e30b0 |
| BookOrder | +0xb8 | 0x64e4360 | 0x64e4aa0 |
| TwapSchedule | +0xa8 | 0x64e36e8 | 0x64e3d28 |

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0, GNU c++filt, Capstone
5.0.7, pyelftools 0.33 and cached locked dependencies. The two builds
are shared with the Book packet. Only the linked post-ThinLTO objects
are read. The clock adapter and allocator are link inputs only. No
node, visor or harness execution.

```bash
set -eu
p=research/work-items/RE-006-order-readers-19c5200
q=research/work-items/RE-008-fam-a-order-decoders
s=research/work-items/RE-001-node115-first-party-serialize-census/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
  d="$PWD/work/book-$i"
  CARGO_TARGET_DIR="$d/allocator" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    -j 5 --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$s/Cargo.toml"
  jem=("$d"/allocator/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
  test "${#jem[@]}" = 1
  rustc +1.95.0 --edition=2021 --crate-type=lib -C opt-level=3 --emit=obj -o "$d/clock.o" research/work-items/RE-006-book-readers-31f1170/clock.rs
  CARGO_TARGET_DIR="$d" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 rustc \
    --manifest-path "$q/state/b/Cargo.toml" --release --locked --offline -j 5 \
    --target x86_64-unknown-linux-gnu -- -Clink-arg="${jem[0]}" -Clink-arg="$d/clock.o"
done
python3 -B "$p/readers.py" work/book-a work/book-b >work/orders.log
cmp "$p/offline.log" work/orders.log
python3 -B -m unittest tests.test_fam_a_order_decoders_115
```

Use --generate to regenerate windows.json and bodies.bin, or --register
then make catalogue for the replacement entries. The original RE-008
census in fam-a-order-decoders.json stays under prior_candidate for each
ID. The 59 physical copies represent ten distinct object bodies.

## Comparison

Every paired CGU (16/16) agrees byte for byte. Both market symbols for
each reader have the same body and RELA shape. The replay selects the
symbol for the inferred market and compares it with the earlier census
representative. layout.txt lists length, first field offset for each
symbol and five or six addresses in ascending reader VA order within each length.
Addresses are target-assisted, inferred from the first corresponding
operand, then reused for repeated references. The script applies S+A-P
with the symbol or its GOT slot, checking the actual addends. There are
1,746 bindings across 3,831 four-byte fields. Before placement 232,019
of 246,831 bytes agree, all differences inside RELA. After placement
246,831 agree with no masks. This tests a proposed layout using #115
addresses. It does not independently predict link order.

The replay checks all CIE and FDE bytes and the 48 LSDAs. The 776 and
1,065 byte visitors have no LSDA. Data checks cover 7,554 signed dispatch entries
including instruction boundaries, expected record names and element
counts, missing and duplicate field formatting, field keys, buffer errors
and Expected::fmt vtables. Panic locations substitute the #115 vendor
root and source path length for the build's paths, preserving line and
column. Shortened and extended bodies, each single-byte flip, each
shifted field, altered table cells, changed exception records and
opposite market slots are negative controls. offline.log preserves the
actual hashes, changed byte offsets and helper comparisons.

## Limits

800 helper bindings agree outside their own relocations. These are
references, including repeats, with no additional credit. The 51 gap
records include 35 unequal extents at 15 addresses (HexBytes, decoder
helpers and the 1,172-byte 0x4821900 where the 1,065-byte candidate
fails) and 16 cleanup differences at four addresses. At
0x30273d0, 0x300c620, 0x300c6b0 and 0x3011310 the candidate loads a
pointer where #115 adds an offset to the address. See the drop records
for the exact instructions. External calls are checked separately.
Full transitive callees, global symbols, other vtables, complete Rust
types, runtime behavior and identity stay open. No gate change.
Next compare the shorter HexBytes reader at 0x32e36c0 to the two
other 2,078-byte callees shared by OrderCore and BookOrder.
