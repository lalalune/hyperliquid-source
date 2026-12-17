# RE-015 #3909 constants • finite chain payload diagnostics

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base ea0cb74a4a59fb17ec2bf2368a263e4695191c1a.

## Reproduce

From repository root with cached MIT zmij 1.0.23, Rust 1.95.0,
Python 3.12.3 and Capstone 5.0.7 run

    d=research/work-items/RE-015-chain-codec-115/json-payload-finite
    bash "$d/check.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

offline.log includes source and lock hashes, two optimized probe builds
compared by SHA, decoded FDEs with bytes and VAs, data, relocation
records and fixture hashes. Only local Rust builds ran.

## Evidence

The scanners called from 0x1d76fd0 and 0x3ef2ab0 send negative zero
and magnitudes above 2^63 with a minus sign through the floating path
(neg/js at 0x1d75f19, sign OR at 0x1d75f52). For fractions and exponents
the target rounds u64 to binary64 before scaling. At 0x1d76871 the
signed scale saturates. Negative scales beyond the 309-entry table
divide repeatedly by 1e308 until zero or in range. Final division
at 0x1d76942 or multiplication at 0x1d768ff precedes sign application.
0x5c525c0 consumes excess exponent digits on the signed zero path.

Parser tag zero reaches 0x5c50dac and becomes unexpected tag 3.
0x5c54bd0 takes the formatter address from a relative slot.
[0x5c55110,0x5c55225) tests tag and finiteness, calls via 0x64e13d0
to 0x5d0e4c0 and uses template 0x430e03. The replay checks all four
previously linked zmij FDEs against #115 without masks (3226 bytes,
excluding alignment). See RE-002-node115-zmij-source-link for provenance.
These are existing dependency matches, with no new registration.

## Implementation and comparison

MIT src/node115-chain-name-codec now constructs positioned errors where
the detailed reader previously declined finite values. Rust core formats
the shortest precision with tie correction. A separate checksum-pinned
zmij build formats Python binary64 values from target factors. No new
crate dependency. Assumes default IEEE rounding.

215240 complete error tuples matched across two sites, five spellings
and two offsets, including halfway inputs, subnormals and negative zero.
Five deliberate corruptions failed. 21 Rust tests, fmt and Clippy passed.
Integer and exponent replay retained 303540 error comparisons. The old
1960 finite exclusions now apply to read_chain_value_with_depth only.
The historical probe expecting detailed None is intentionally superseded
and preserved unchanged. The check script redirects only that assertion.

No full compiled reader identity, exhaustive rounding proof, allocator,
trap or unwind coverage, runtime or gate claim. Next trace significand
overflow at the two indirect calls via 0x64e1338 and 0x64e1340.
