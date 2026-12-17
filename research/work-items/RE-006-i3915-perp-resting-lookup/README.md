# RE-006 issue #3915 · Perpetual resting-order lookup

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and scope

Does the open lower-half FDE at `0x2c2e060..0x2c2e230` use the spot lookup's
order and owner checks after selecting a perpetual book? This packet adapts
the MIT [orderref model](../RE-006-node115-orderbook-fde-rebuild/lib_pie.rs)
in `lib.rs` and registers one unlinked Rust section in `fp-orderbook.json`.
The [placement analysis](../RE-010-node115-exchange-resting-priority/)
describes the surrounding collector and priority calculation. Neither receives
credit here. The component assignment follows the already compared spot
lookup at `0x2c2de60`, the shared order index and slab layout, and the
perpetual accessor's `l1/src/books.rs:14:16` bounds check.

## Observations

The collector at `0x2703230` calls the lookup at `0x27036d0`. The accessor
splits the index at 10,000, selects a 512-byte DEX entry and then a
288-byte book. With one entry the lookup compares the key at +8 directly.
With more entries it multiplies the key by `0xf1357aea2e62a9c5`, rotates
left 20 and calls the probe. An out-of-range probe result takes the bounds
panic. An out-of-range slab index from a valid entry returns zero.

The slab stride is 272. Tag 2, any mismatch in the 20 bytes at +248,
and absent keys return zero. The two words at +176 and +224 pass to a
calculation together with the original flag, index and exchange. The
result tag `0x1a2` returns the word at +8. Otherwise the caller moves
112 bytes to the error drop and returns zero. The price and current size
names follow the placement and slab evidence. The error variants and
`NonZeroU64` representation are layout models.

| Object field | Target binding | Evidence |
| --- | --- | --- |
| +0x26 | 0x276e000 | Perpetual book accessor, books.rs Location at 0x6437528 |
| +0x8a | 0x26f5c10 | Shared with spot call at 0x2c2deff |
| +0x12c | 0x2bc0050 | Perpetual calculation, spot site 0x2c2dfa5 uses 0x2bbfd50 |
| +0x1a2 | 0x2c94f00 | Shared error cleanup at spot site 0x2c2e01b |
| +0x1bd | 0x644ac08 | Entry bounds Location at z_vendor/indexmap/src/map.rs line 762 column 26, shared at 0x2c2e04a |
| +0x1cc | 0x64df620 | Bounds panic GOT entry resolves to 0x1680cbf |

The verifier reads both Location structures and their path relocations.
The independently authored bounds expression is at `lib.rs:64:27`.
The paths and coordinates differ. This is a checked correspondence for the
same indexing operation. No data equality or linked identity is claimed.
The probe uses a linear reference search, the calculation is an opaque
out-of-line boundary, and only valid accessor indices are modeled. Tests
inject successes and failures at that boundary. Helper bodies, invalid DEX
handling, the original type definitions and the full denominator remain open.

## Offline reproduction

From this directory run

```sh
python3 verify.py
cargo +1.95.0 test --offline --locked
sha256sum -c MANIFEST.sha256
```

The verifier reads the ELF statically, parses .text FDEs, and compares
two fresh Rust 1.95.0 offline locked release builds with PIE relocations
and v0 names. GNU c++filt 2.42 demangles the bindings. The unmodified
object body in `bodies.bin` agrees at 441/464 bytes raw and 440/440 outside
the six explicit four-byte RELA fields. `records.json` retains every raw
difference. Fifteen controls cover truncation, changed code, missing RELA,
all six object symbol substitutions and all six target edge substitutions
including the spot calculation and another valid Location. See
[offline.log](offline.log) for the run and four Rust tests. No capture
execution, address placement or gate change.
