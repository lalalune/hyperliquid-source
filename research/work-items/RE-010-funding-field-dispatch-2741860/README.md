# RE-010 — Funding field dispatch at `0x2741860`

**0/1,762 differing bytes** on Linux x86-64 node #115 after placing one
ELF RELA field in the function. The raw rustc function differs in four
bytes. The separate jump table matches **0/68 differing bytes** after
placing all 17 entries. The [offline log](offline.log) records 16 passing
Rust tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The byte-exact claim covers [`target_fn`](src/main.rs) and its dispatch
table. Rust names and types are inferred. The opaque alternative models
an indirect return. This function only writes the two bytes of `Parsed`.
The full result size and other variants in the original program are unknown.

## Behavior and evidence

RDI points to the result slot. RSI and RDX supply the input pointer and
byte length. The function copies RDI to RAX, subtracts 13 from the
length and checks the unsigned result against 16. Lengths outside 13–29
go directly to the default at `+0x6d9`. Within that range, a signed
32-bit table entry selects the block for the length. Length 13 loads
byte 0 into ECX and branches on `'h'` (`+0x5fb`) or `'d'` (fallthrough
`+0x036`); length 19 similarly branches on `'u'` (`+0x66b`) or `'o'`
(fallthrough `+0x468`). Every other active slot compares consecutive
bytes from offset 0, including the last byte, with immediate constants.

| Length | Table offset | Code offset | Exact input | Result bytes at +0, +1 |
| --- | --- | --- | --- | --- |
| 13 | +0x00 | +0x021 (`'d'`) | `default_clamp` | 9, 2 |
| 13 | +0x00 | +0x021 -> +0x5fb (`'h'`) | `hl_only_perps` | 9, 4 |
| 17 | +0x10 | +0x1bf | `asset_to_premiums` | 9, 0 |
| 18 | +0x14 | +0x399 | `default_impact_usd` | 9, 3 |
| 19 | +0x18 | +0x453 (`'o'`) | `override_impact_usd` | 9, 1 |
| 19 | +0x18 | +0x453 -> +0x66b (`'u'`) | `use_binance_formula` | 9, 5 |
| 21 | +0x20 | +0x523 | `perp_to_funding_clamp` | 9, 8 |
| 26 | +0x34 | +0x0b5 | `perp_to_funding_multiplier` | 9, 6 |
| 29 | +0x40 | +0x271 | `perp_to_funding_interest_rate` | 9, 7 |
| Other or mismatch | | +0x6d9 | | 9, 9 |

The remaining 10 slots select the default. A successful
`asset_to_premiums` clears ECX and uses its own stores and return. The
last comparison for `use_binance_formula` branches to `+0x6db` on
equality and falls through to the default otherwise. Both return
sequences store CL at +1, then 9 at +0.

The [tests](src/tests.rs) cover all nine field codes plus the default
ignore code, lengths 0–30 across multiple fill bytes, both shared-length
first-byte switches (length 13 and length 19) across all 256 leading
bytes, every proper prefix and suffix, and all 44,625 substitutions of a
single byte, including NUL and non-UTF-8 values. They also check
delimited subslice matches, case, whitespace, aliases and long inputs
whose low length bytes match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows the entry at `.eh_frame_hdr+0x389c4`
to `.eh_frame+0xaa7b8`. The FDE covers `[0x2741860, 0x2741f42)`,
ending immediately after the final return. The 24-byte `zR` CIE matches
in full. Both FDEs have empty augmentation and no LSDA. The node's
three `DW_CFA_nop` bytes match the object, which has four additional
zero bytes of terminal alignment. The verifier checks those bytes
explicitly. The target codegen unit has no `.gcc_except_table`.

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x14 | `.rodata.target_fn` | −4 | `0x5f4a30` |
| `.rodata.target_fn` +4i, i = 0…16 | `.text.target_fn` | code offset + 4i | `0x2741860` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x2741860` |

The verifier checks the symbol extent, exact relocation set, section
symbols, addends and four raw zero bytes per field. It computes
`S + A − P` in memory. The table addend includes the slot offset because
the CPU adds the table base to each displacement. The verifier decodes
the linked LEA and all destinations independently, checks all 175 byte
comparisons (including both length-13 and length-19 first-byte switches)
and their branches in both copies, and compares every byte of the
function and table. Flipping one bit at `+0x26` (the `'h'` dispatch byte
for `hl_only_perps`) or `+0x14` (LEA displacement) in separate copies
must produce exactly one mismatch at the changed offset.

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `87db6329bc4aed04dc507e4f70b7f00d83873695eb47a7220bc45cb37679f52d` |
| Target and placed function | `8f5522895a681b0b14954453d3b84c55d6f8043469138683a426261e2942a7e7` |
| Target and placed table | `6b5d9f47503ce5f5fc2d04e364e8d30f35b3991c1961ab1087d5335bf2b678b4` |

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+ and a
system linker. [check.sh](check.sh) uses only
`/tmp/neon_762b/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc`
at `1.95.0 (59807616e 2026-04-14)`. Both builds run under `nice -n 15` with
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`.
The node is read as data.

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```

[Replay](replay.py) checks the manifest, rebuilds in a temporary
directory and compares the entire transcript with `offline.log`.
To regenerate the log and manifest after a change, run
`python3 replay.py record /tmp/neon_758_hl/hl-node`.
