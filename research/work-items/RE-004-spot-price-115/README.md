# RE-004 #3908 · Converting a floating spot price into integer units

Component `assets`, Linux x86-64 node #115, ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository baseline `e63905d80d5631b48e37149b4cbfe6f6b5a4beb7`.
One complete first-party function compared. No gate change.

## Reproduce

Run at the repository root on Linux x86-64. This only reads the captured
ELF. The tests execute the reconstruction. [Offline output](offline.log)
omits the checkout prefix. [Manifest](MANIFEST.sha256) covers the packet.

```sh
p=research/work-items/RE-004-spot-price-115
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c476a0 --stop-address=0x3c479b6 artifacts/node/115/hl-node
python3 tools/byte_window_overlaps.py
```

[Replay](replay.sh) builds vendored rust_decimal 1.36.0 with the
[existing lock](../RE-004-i3913-a-trial-rates/Cargo.lock), then compiles
[units.rs](units.rs) and [price.rs](price.rs) twice with rustc 1.95.0
(59807616e, LLVM 22.1.2), edition 2021, opt-level 3, overflow checks,
16 codegen units and ThinLTO on the binary. Python 3.12.3 and pyelftools
0.33 read the ELF objects. Both runs must reproduce [bodies.bin](bodies.bin)
and [census.json](census.json) exactly. Only the first build writes them
when explicitly passed `--generate`.

## Evidence

All addresses below are linked virtual addresses. The
[existing edge](../RE-001-node115-loc-edge-3c47999/) identifies the
out-of-bounds path. The [inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv)
listed the function as bracketed and uncompared. FDE 0xe54020 covers
[0x3c476a0,0x3c479b6), file offset 0x3c466a0, followed by ten INT3 bytes.
The object STT_FUNC spans 790 bytes. The FDE range, augmentation and CFI
match after resolving the linked start and CIE back-reference. No LSDA.

* Calls at 0x2d22214, 0x58dd784 and 0x58de164 use GOT 0x64e80c0.
  All three set RDI to a stack result, RSI to metadata, RDX to the
  index and XMM0 from XMM1. Each tests the word at result+0 against
  418, then reads the qword at +8 on success. The census includes the
  call context and enclosing FDE start. These are positive xrefs only.
* Failure to convert XMM0 writes 176 before indexing. The zero path
  extracts the sign and reads twelve zero bytes at 0x4553c4. Nonzero
  finite values reach 0x5c43c60 with the binary significand, adjusted
  exponent and sign. The comparison includes subnormal handling.
* At 0x3c4780d the index is bounded by metadata+16. Records at the
  pointer in +8 have stride 32. The qwords at record+8 and +0 are
  checked in that order against metadata+40. Token storage at +32
  has stride 344. The subtraction at 0x3c47858 takes the byte at
  second token+73 minus first token+72. The linked locations for the
  three exceptional paths are l1/src/spot_meta.rs 590:25 (index),
  119:33 (token unwrap), and 1055:9 (subtraction overflow).
* At 0x3c47877 the GOT slot 0x64e6468 resolves to the
  [shared scaler](../RE-010-node115-l1-shared-decimal-scaler-byte-match/)
  at 0x421e9d0 with mode 2 and the difference in ECX. On success the
  qword must be nonzero. Zero and a failed scale both produce tag 173.
  A failed scale first disposes of the original 112-byte error.
* Drops at 0x42320d0 and 0x3d57b80 both subtract 61 in the low tag
  range. The relative tables at 0x7c7828 and 0x7bca70 route tags
  172 (scale refusal), 173 and 176 directly to pop/pop/pop/ret at
  offset 0x1ba. Tag 61 routes to +0xc5 as a distinguishing control.

## Implementation and comparison

The inferred model uses quote wei precision minus base size precision.
Mode 2 multiplies by a checked power of ten, rounds ties to even and
converts to unsigned units below i64::MAX. The explicit zero guard
and checked NonZeroU64 construction model the branch and eager error
destruction. Names, wrapper type and exact original source are inferred.
The error projection adapts the repository's MIT
[B19 envelope](../RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src/err.rs)
with the three additional tags. The unused variants model layout and
out-of-line destruction. A reduced seven-variant probe inlined frees
and produced 688 bytes. A direct pair destructure and two metadata
lookups produced 790 bytes with eight residual bytes from interchanged
loads. Passing the temporary Decimal by value to the second stage and
using a slice plus borrowed pair reproduces the observed scheduling.

[Comparator](census.py) checks all 13 four-byte object relocations,
including offsets, kinds, symbols, addends and zero initial fields.
The census gives each destination in field order. For PC32 and PLT32
use the symbol or linked call target, for GOTPCREL use the slot, then
apply S + A - P. No other mask. Raw equality is 741/790. All 790
bytes agree after placement. Only this FDE matches among same-size
.text FDEs under the relocation mask. As supporting evidence only,
the rebuilt rust_decimal base2_to_decimal is 1435/1453 raw and
1453/1453 after six placements with matching CFI. Its existing
dependency window receives no new credit.

Seven tests cover layouts, conversion failure before indexing, invalid
spot and token indices, precision underflow, rounding ties, signed zero,
decimal overflow, exponents 19 and 20 and the strict i64::MAX limit.
The verifier rejects one-bit flips at ten code sites and all 13
relocation fields, including changes invisible to a mask-only check.

## Limits

The location records in the ELF are validated separately. Source paths
and line numbers in the rebuilt objects differ. The model implements
only the selected scaler mode. Other paths in the two destructors,
payloads for unrelated tags, panic implementations, complete metadata,
other references, vtables and whole-ELF layout remain open. The tests
are offline controls. No runtime differential claim. Next trace how
the three callers consume a refused or rounded quote.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:1055:9` in 0x3c476a0; the harness had that code in `price.rs`.
It is now `Meta::spot, Meta::token and Meta::digits` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
The three spot_meta Locations #115 loads (token unwrap 119:33, spot index 590:25, decimal difference overflow 1055:9) are now at those lines and columns; the old free fn digits became Meta::digits (name provisional). replay.sh remaps PACKET/l1 to l1 and the local rust-src to /rustc/COMMIT. bodies.bin is unchanged; census.json changed only in symbol hashes and anon constant order.
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
