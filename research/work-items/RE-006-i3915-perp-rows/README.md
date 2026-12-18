# RE-006 #3915 • Which rows can the perpetual child callback return?

Orderbook, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Static comparisons against the capture. Base
e0247d89ff, replayed on f9c2f9dc7a. New MIT projections reuse the MIT
[spot slab](../RE-006-i3915-slab-row/), [trigger](../RE-006-i3915-trigger-row/),
[adjustment](../RE-006-i3915-trailing-price/) and
[formatter](../RE-006-i3915-trailing-text/) work. No gate change.

## Results

| Body | Whole FDE | Raw equal / size | RELAs | Placed equal | LSDA bytes |
|---|---|---:|---:|---:|---:|
| Slab | 0x58eb9d0..0x58ebe9e | 1147 / 1230 | 25 | 1230 | 52 |
| Trailing row | 0x58ec4f0..0x58ecabb | 1335 / 1483 | 42 | 1483 | 68 |
| Trigger row | 0x58ed0f0..0x58ed65d | 1281 / 1389 | 32 | 1389 | 76 |
| Trailing description | 0x5a20830..0x5a20e7a | 1396 / 1610 | 64 | 1610 | 96 |

Zero raw-equal bodies, four relocation-qualified, zero unmatched in this
selection. [windows.json](windows.json) stores every raw difference, ELF
relocation, FDE and call site. [unplaced.bin](unplaced.bin) contains the
compiler output, [bodies.bin](bodies.bin) the placed bytes. Four windows
cover only the first 5712 bytes of each file. The appended eleven shared
formatting helpers are confirmations only. Offsets inside condition.results
are relative to condition.offset. No additional credit for the
[collector twin](../RE-006-i3915-perp-children/) or drops.

## Observations

* Scanning all .text E8 rel32 candidates, then decoding from caller FDE
  starts, gives six slab calls, six trigger calls, seven trailing row
  calls and one description call. None of these starts appears as a
  .rela.dyn RELATIVE addend. The callback at 0x59448b0 reaches trigger
  at 0x5944baa, trailing at 0x5944bc3 and slab at 0x5944bee. Slab and
  trigger call 0x5b72fa0 at 0x58ebc6c and 0x58ed440 respectively.
  Trailing constructs an empty vector. All three call the kind formatter
  through 0x64e5a58, pointing to 0x4497070.
* The slab builder reads book +0x110 at 0x58eba4c. A multiply by
  0x346dc5d63886594b and shift of the high half by 11 yield the quotient
  by 10000. It must equal the qword at metadata +0x50. Subtracting 10000
  times the quotient yields the index checked against +0x10. A 32-byte
  stride from pointer +8 selects the symbol and byte +0x1d. A failed
  lookup sets up an empty symbol at 0x58ebdfb before the unwrap at
  0x58ebe0e. A present, empty name takes 0x58ebb1e and continues.
  0x58ebb32 rejects scales >= 7. The checked difference from 6 selects
  the price divisor. Current and original sizes use the scale directly
  and bypass division for zero. The entire 2048-byte power table at
  0x91b7c0 agrees with repeated binary64 multiplication by ten.
* The slab input word +0xd8 reaches output +0xa8 at 0x58ebdde.
  All six callers pass the same result address to a 168-byte memcpy,
  excluding this word. The low kind dword below two selects N/A,
  otherwise Triggered. The position byte comes from +0x10c.
* Trigger checks presence and nonzero size separately at 0x58ed23f
  and 0x58ed25a. Missing and present-zero produce the same zero amount
  at +0x68 and +0x88. Only missing sets +0x92 via 0x58ed536. Comparing
  the saved side with byte +0xc1 at 0x58ed328 selects below on equality,
  above otherwise. The price template is at 0x43697b. Output +0x91
  is one and +0xa5 is five.
* The trailing path already receives the market number in rsi. It tests
  the first dword against one at 0x58ec539 before converting lots. It
  calls 0x5a20830 at 0x58ec6af with output rsp+0x68 and moves the
  returned 24 bytes to +0x18..+0x30. The description independently
  tests +0xc8 and +0xd0 for immediate and waiting. The comparison at
  0x5a20a71 uses a dword at +0xb8, whereas the caller reads one byte
  at 0x58ec6ce. The 257 formatter fixture distinguishes these widths.
  The two views agree for canonical 0 and 1 with zero upper bytes.
* Two additional insertion FDEs, 0x5919780..0x5919fbd and
  0x5919fc0..0x591a7fd, compare book +0x110 with the incoming market.
  On the paths to +0x303 they save the old state +0x38 in r13 and
  write back a saturating increment at +0x29f. The quotient by 10000
  indexes 0x510-byte records. The pointer/count offsets are +0x1338
  and +0x1340 in the first, +0x7c8 and +0x7d0 in the second.
  Both pass the unmodified market, original order pointer, old counter
  and selected record to 0x58ec4f0, with result rsp+0x480. The memcpy
  at +0x371 copies 216 bytes from that order to rsp+0x1c0. The copy
  and old counter then reach 0x4dd7010. The insertions array retains
  the checked instructions. This supports the projected input size
  and ID origin. Neither caller gets byte credit.
* A zero best bypasses adjustment at 0x58ec6c8. Absolute subtraction
  at or below zero and overflowing addition produce no threshold.
  Relative adjustment divides by signed 100000, adds one, multiplies by
  best, rounds via 0x64e1890, clamps and floors the result at one. The
  threshold price goes to +0x80. Position is zero even for absent size.

## Interpretation and comparison

[market.rs](market.rs) and [row.rs](row.rs) project the shared metadata
and result fields. Names, the optional priority interpretation and private
Rust types are inferred. Synthetic tests supply kind, child and description
contracts. The description has its own independent build. A single-module
slab clone produced 1231 bytes with an extra scale load. Separating symbol
lookup in a Rust module produced the observed reload of the base pointer
after cloning. Reading the book number after destructuring trigger input
also matched its load schedule. Exporting the trailing row directly gave
1476 bytes with a return pointer move. An internal function called by the
public wrapper gave 1483. These choices constrain code generation without
establishing the original module boundaries.

[rows.py](rows.py) and [condition.py](condition.py) compare two fresh
builds per crate. Each isolated STT_FUNC spans the entire matching FDE.
The only text changes are S+A-P at four-byte PC32, PLT32 and GOTPCREL
fields with addend -4. No masks. Target bindings use observed #115
addresses. The comparator checks GOT pointees, direct entries, memcpy
and unwind-resume imports, constants, three vtables and the linked
formatter methods. Panic references from market.rs:56:24 and 76:15
bind by role to l1/src/perp_meta.rs:163:38 and 287:28 at 0x64768a8
and 0x6478258. The source paths and coordinates differ.

CIEs and LSDAs agree after placement. Slab has an 88-byte object FDE
versus 84 linked, with the length field and four extra zero DW_CFA_nop
bytes retained. Bytes 4..84 agree. The other three placed records agree
in full. [offline.log](offline.log) records 7264 rejected controls plus
nine shifted vtable slots. These include bit flips at each code byte,
shifted bindings, changed RELA kinds and addends, truncation, omitted
relocations, shifted frame references and corrupted exception tables.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
Direct rustc 1.95.0, edition 2024, opt-level 3, overflow checks, PIC
staticlibs, four codegen units, ThinLTO and save-temps. The trigger and
description use the adjacent amount.rs as a PIE rlib with embedded bitcode.
No Cargo dependency graph. Only the synthetic Rust tests execute.
From the repository root run

```sh
d=research/work-items/RE-006-i3915-perp-rows
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work/i17
rustc +1.95.0 --edition 2024 --crate-type=rlib research/work-items/RE-006-i3915-trailing-text/amount.rs -o work/i17/libamount.rlib
for c in slab trigger mapped trailing; do
  rustc +1.95.0 --edition 2024 -Coverflow-checks=yes --extern amount=work/i17/libamount.rlib --test "$d/$c.rs" -o work/i17/$c-test
  work/i17/$c-test
done
python3 "$d/rows.py" >work/i17/replay.log
diff -u "$d/offline.log" work/i17/replay.log
objdump -d -Mintel --start-address=0x58eb9d0 --stop-address=0x58ed65d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a20830 --stop-address=0x5a20e7a artifacts/node/115/hl-node
```

The 17 tests cover layout, lookup boundaries, scale 0..6 and underflow,
empty names, zero and absent lots, trigger direction, priority, saturation,
rounding above 2^53 and formatting sentinels. Valid projected inputs only.
Separate static archives model direct calls via wrappers. Final link,
full callee and data identity, tail or indirect incoming edges, unwind
execution, runtime behavior and the component denominator remain open.
Next compare the two insertion FDEs through the 0x4dd7010 return and cleanup.
