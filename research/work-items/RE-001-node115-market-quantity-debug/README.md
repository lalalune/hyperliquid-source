# RE-001 #3929 · Spot and Perp quantity formatters in Book diagnostics

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 367470a24c. Static analysis. The question is which market
and quantity each of eight unattributed S3 extents formats.

## Evidence

Each row gives two complete .text FDEs in ELF virtual addresses. The
direct Debug impl is 196 bytes. The inlined reference adapter is 199
bytes and dereferences its input once more. The slot is a RELATIVE
relocation at +24 after a (0,8,8) vtable header for the direct method.
The last column is an instruction loading the reference callback.

| Quantity | Direct | Slot | Reference | Book LEA |
| --- | --- | --- | --- | --- |
| Perp Px | 0x269bda0 | 0x64300c8 | 0x26a0db0 | 0x241e5f1 |
| Spot Px | 0x269be70 | 0x6430088 | 0x26a1110 | 0x241f191 |
| Perp Sz | 0x269c010 | 0x64300e8 | 0x26a0ce0 | 0x241e60d |
| Spot Sz | 0x269bf40 | 0x6430108 | 0x26a0c10 | 0x241f1ad |

The [crossed-book formatter packet](../RE-006-i3915-crossed-book-format/README.md)
traced the two 448-byte Book parents but left field formatting opaque.
The final callbacks for last_trade_px and total_sz identify the markets
of 0x241e4b0 (Perp) and 0x241f050 (Spot). The four-byte string records
at 0x64374d8 and 0x64374e8 resolve to 0x45a0d0 and 0x45a114 respectively.
The rebuild checks their compiler data, lengths and string relocations.
The leading literals are Px at 0x5f4208 and Sz at 0x5f420b. Two core
fmt::write calls through 0x64df6f0 use templates 0x433a2e and 0x43df9a.
The final indirect write at vtable +24 emits the closing parenthesis
from 0x5f420a. These first-party quantity implementations are allocated
to assets, following the [trailing-stop packet](../RE-001-node115-trailing-retracement-debug/README.md).

## Implementation and comparison

`qty.rs` adapts that MIT packet's market and nonzero display model,
retaining direct and reference forms together. The helper at 0x24a7c50
matches the rebuilt 19-byte string Display with pad at 0x64df720.
The 254-byte price display at 0x26e3130 uses the decimal pairs at
0x46ea12 and pad_integral at 0x64dfa00. Both helpers match outside
their checked fields. The existing Tokio Id label on the latter is
compatible with shared unsigned formatting code. It does not establish
a Tokio type for the price. Sz selects u64 Display via 0x64e0a98.
Neither helper receives new credit.

All eight distinct compiler symbols and corresponding FDEs match
outside 72 four-byte RELA PC32 or GOTPCREL fields with checked
destinations. Zero raw-equal windows, 1,296/1,580 bytes raw,
1,292/1,292 outside relocations. There are four distinct unplaced
byte sequences (790 bytes). Each Spot and Perp pair has identical
unplaced instructions and different compiler data references. Market
assignments come from those references. All eight swaps fail, as do
one low-bit change per position and one truncation per window. The
CFI programs agree modulo trailing zero padding. All eight lack LSDA.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and rustc
1.95.0. No third-party Rust dependencies. From the repository root
the replay compiles with -O, edition 2024, checked overflow, ThinLTO,
16 codegen units, saved temporaries and a no-op linker. It checks the
source hash, records and unplaced bodies on both runs. Initial capture
used --record then --register and `make catalogue`.

```sh
set -e
p=research/work-items/RE-001-node115-market-quantity-debug
(cd "$p" && sha256sum -c MANIFEST.sha256)
for pass in 1 2; do
    python3 -B "$p/replay.py" --check "work/qty-$pass" >"work/qty-$pass.log"
    diff -u "$p/offline.log" "work/qty-$pass.log"
done
objdump -d -Mintel --start-address=0x241e4b0 --stop-address=0x241e630 artifacts/node/115/hl-node
```

The original nominal types, price scale, handling of zero on construction,
concrete writer, full pad and fmt::write implementations, CIE and integrated
placement remain open. No runtime or acceptance gate claim. Next trace
the write to Book +0x108 to test the nonzero price inference.
