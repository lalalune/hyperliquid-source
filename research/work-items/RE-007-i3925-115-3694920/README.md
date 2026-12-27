# RE-007 · Vaults #3925 · Which reserve word feeds 0x3694920?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static ELF VAs.

## Evidence

The [prior receiver test](../RE-001-i3925-vaults-bole-receiver/) shows shared
heap compatibility. This comparison connects the R8 lookup to named decoder
fields independently of the caller. The prior bid/ask label in [original.log](original.log)
has no support from the field placement. Both multipliers correspond to the
last qword of a leg. The separately decoded UsdcPx occupies value +0x10.

* At 0x3733167 the row reader passes BoleToken (9 bytes), then calls the
  [Reserve reader](../RE-002-node115-reserve-reader/) at 0x3733194.
  In its map arm 0x326db66 passes LegMap (6 bytes). Success sets the flag
  at stack +0x68. Its absence leads to the missing key `l` at 0x326e678.
  Four 16-byte blocks pass through stack +0x1f0, +0x200, +0x230 and +0x240
  into result +0x40..+0x80 exclusive. UsdcPx at 0x326dbed instead feeds
  stack +0x1a0 and the store at 0x326e34f.
* With the result at stack +0x50, three 136-byte memcpy calls move the
  suffix starting at +0x78 via +0x100 and +0x190 to row +0x30. All resolve
  through slot 0x64df508. The key takes the first eight bytes of a 184-byte
  row. Thus value offsets +0x58 and +0x78 become row +0x60 and +0x80.
* The R8 ring path at 0x36949ff uses that stride and skips the key. The
  tree uses 176-byte values. At 0x3694a3b the multiplier is loaded from
  value +0x58 + 32 × (side XOR 1). Side zero at 0x44a9687 selects +0x78.
  Both offsets match the loads at 0x36a0282 and 0x36a0305 in the
  [index writer](../RE-007-bole-index-writer-115/).

## Interpretation and limits

This supports a BoleToken to Reserve map with two leg indices. Index semantics
remain inferred. The comparison establishes layout compatibility, without
proving unique nominal type, allocation provenance or whether RSI is a Rust
method receiver. R7 stays weak under the [rules](../RE-001-node115-ownership-rules/rules.md).
Next seek a named user-state operation that binds RSI independently of R8.
No ownership, registry or gate change. No new Rust build, helper closure,
runtime or whole-ELF claim.

## Reproduce

From the root with Python 3.12.14 and Capstone 5.0.7 (tested on Darwin arm64).
The baseline reads the existing placed candidate without masks, 649/649 equal.
The [new log](new.log) records five complete FDE hashes and selected instructions.
Both sides agree and eight incorrect offset hypotheses fail. These are static
operand checks on selected paths, without emulation or exhaustive CFG analysis.

```sh
set -eo pipefail
p=research/work-items/RE-007-i3925-115-3694920
python3 -IB "$p/baseline.py" | cmp - "$p/original.log"
python3 -IB "$p/replay.py" | cmp - "$p/new.log"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
