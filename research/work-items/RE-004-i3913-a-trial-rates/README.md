# RE-004 · Issue #3913 · Fee trial rate conversion

Component `fees`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a7676eab179b4f4cf925d0636a90a7b0410b4855. ELF virtual addresses.

## Result

The mapped inventory listed 0x36a5540 as a bracketed residual. The
start_fee_trial call at 0x3c184d6 establishes the connection. Its previous
harness used a floating parser in place of this function. The new implementation
in src/node115-fees/src/trial_rates.rs takes a decimal parser and a length
error constructor. The build here supplies rust_decimal 1.36.0 and the
fallback through f64 identified in RE-010-node115-l1-shared-decimal-fallback-byte-match.

| Complete FDE | Raw equal | Equal outside compiler relocations | Registration |
|---|---:|---:|---|
| 0x36a5540..0x36a58c8 | 867/904 | 864/864 | fees, relocation qualified |
| 0x421e4e0..0x421e630 | 325/336 | 324/324 | shared helper, excluded |

Both saved .bin files are compiler output before linking. The only
normalization is the four bytes of each compiler PLT32 or GOTPCREL field.
records.json lists every raw difference and binding. The verifier checks
the two complete STT_FUNC sections, verifies the independently linked
library's actual call destinations and checks node RELATIVE slots. Only
one 904-byte FDE below 0x5490000 matches outside these fields. No twin
or placed operand credit.

## Evidence

Change types: non-ui

Proof of change: The length checks at 0x36a5551, 0x36a55ca, 0x36a5640
and 0x36a56b3 compare byte lengths with 101. The descriptors occur at
+24, +0, +72 and +48. Each early rejection writes tag 0x158 and the
descriptor address at output +8. The parser's failure preserves its tag.
Success 0x1a2 extracts a 16-byte decimal, then the optional float conversion
uses error 0xaf. The eager error is dropped on success. The drop table
at 0x7c7828 sends 0xaf to the return sequence at 0x423228a. All four
successes write doubles at +8, +16, +24 and +32. Names follow the
RE-004-node115-start-fee-trial rate order. Borrowing the descriptor in the
error models the observed pointer. Its later use and ownership are unknown.

The first three fields call the parser via 0x64e4e60, Decimal::to_f64 via
0x64e4e68 and drop at 0x42320d0. The last calls 0x421e4e0 via 0x64e6af0.
This wrapper uses exactly those same three destinations. Separately,
0x36a5c24, 0x36a5c33 and 0x36a5c42 load the six protocol scales at
0x79d4d0 in reverse pairs. Six loads reference the 5e-6 floor at 0x459388.
The verifier checks all nine xrefs and the binary64 encodings.

Test results: Two fresh offline builds agreed on both sections and all
13 relocation records. Python rejects all 9,920 single-bit target changes,
misdirected slots, changed symbols, altered constants, missing fields,
placed operands and truncated bodies. Rust checks failure order, UTF-8
length, the 100/101 boundary, decimal fallback and nonfinite text.

Runtime logs: [offline.log](offline.log) contains static checks and independent
Rust tests only. The captured binaries were never executed.

## Reproduce

Use Linux x86-64, pyelftools 0.33, rustc 1.95.0 (59807616e), cached locked
packages and the repository vendor paths. The harness uses edition 2021,
opt-level 3, checked overflow, ThinLTO, 16 codegen units, save-temps and
tikv-jemallocator 0.6.0. From the repository root run

```sh
d=research/work-items/RE-004-i3913-a-trial-rates
python3 -B "$d/verify.py" --build
python3 -B -m unittest -v tests/test_fees_a_trial_rates_115.py
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 tools/byte_window_overlaps.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Limits

A version destructuring all four references up front compiled to 932
bytes. Supplying a unit length error produced 878. Neither qualifies.
The shared error layout is a projection. The compiler parser, float and
drop bodies have lengths 596, 838 and 224 versus 502, 669 and 842.
Their symbols and native destinations are bound, their bodies remain
outside this claim. The harness uses rust_decimal without default features.
An optional std build could not resolve borsh offline. The existing decimal
parser and vendor-overflow packets independently compare the first two
native dependencies. Remaining work includes the full shared error layout,
drop dispatch, unwind metadata, placement and integration into the action
handler. Full-scope identity remains open.
