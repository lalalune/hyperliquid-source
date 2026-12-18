# RE-001 #3929 · VoteGlobalAction fff payload at 0x46b7e70

Component action-wire. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2d3875d7bf. Static comparison of one complete function. No gate change.

## Observations

The s3 residual ledger row 87668 has empty attribution. The .text FDE covers
ELF VAs [0x46b7e70, 0x46b818d), file offset 0x46b6e70. In the 0x46b9320
dispatcher, the jump at 0x46badde targets 0x45972b0. That writer and
0x47299f0 load the same three bytes `fff` at 0x7da341 and call this payload
at 0x4597405 and 0x4729b47 respectively. See also RE-001-node115-pretty-variant-tags.
Both call sites refer to one function.

The DWORD at RDI is compared to 1. The unequal path quotes `b` from
0x7d9f8b. The equal path passes `c` from 0x7d9f97, length 1 and field
count 2 to 0x4593400. The two key writes through 0x4713ba0 use `i` at
0x7da0d4 and `a` at 0x7d9f99. The values loaded at offsets 8 and 16
go to 0x46ef580 in that order. Colon and space precede each decimal
string. 0x4734790 finishes the variant. The impossible-state branches
use the serde_json ser.rs panic Locations at lines 664 and 747, column 42.

## Inference and comparison

These observations support Counter in src/node115-alt-trading-action-serialize/src/vote_global.rs.
The tag choice, keys and value order belong to the action payload. The
formatter helpers are dependencies. Original identifiers and invalid tag
semantics remain unknown. The independent MIT probe specializes the two
number fields for a borrowed Vec and calls the formatter with a reborrow
before writing the decimal digits. It adds add.rs to a temporary copy of
the licensed serde_json 1.0.154 and adjusts only inlining attributes in
the existing methods. Other and Vec::reserve keep the generic helpers
exercised with different field counts, key lengths and element widths.
These are probe choices. No captured code executes.

Two fresh release builds agree on all 797 object bytes. The census stores
both byte streams (object in bodies.bin, target hex in census.json), masks,
resolved destinations and helper comparisons. Raw agreement is 702/797.
All 697 bytes outside the 25 actual four-byte ELF PC32, PLT32 and GOTPCREL
fields agree. Their addends are -4. CIE and CFA programs and range agree,
with no LSDA. Flipping each stable byte separately rejects the comparison.
Flipping each displacement separately breaks its destination check. A shorter
frame is rejected. Replacing number with generic serialize_field in the same
build produces two outlined calls in 364 bytes. The Rust test covers both
variants, zero, the 9999/10000 boundary and u64::MAX.

| Direct helper | Probe bytes | Target bytes | Result |
|---|---:|---:|---|
| 0x4593400 struct variant | 733 | 843 | different extent |
| 0x46708b0 escaped contents | 552 | 552 | 512 stable bytes agree |
| 0x4713ba0 key | 515 | 520 | different extent |
| 0x46ef580 decimal digits | 322 | 322 | 294 stable bytes agree |
| 0x4734790 variant end | 70 | 631 | different extent |
| 0x43bd910 reserve | 127 | 142 | different extent |

No helper is registered here. The memcpy GOT entry is 0x64df508 and
the panic slot 0x64df730 resolves to 0x1680e60. The two probe Locations
point into the appended method at 2299 and 2295, column 9. Source paths
and coordinates differ. No indirect dispatch table is required by the
compared body. Helper closure, dynamic placement, nested relocations,
other callers and whole-ELF identity remain open.

## Reproduce

Run from the checkout root with Python 3.12.3, Capstone 5.0.7 and rustc
1.95.0. The build uses the locked offline sources, ThinLTO, opt-level 3,
overflow checks, saved temporary objects and one codegen unit for the
probe. Use a fresh output path.

```sh
p=research/work-items/RE-001-node115-pretty-counter
python3 "$p/census.py" work/pretty-counter-replay --build
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial creation used census.py with --write and register.py with --register
followed by make catalogue. Next compare the PP payload at 0x46c6c90,
where the same integer field writer is used within nested variants.
