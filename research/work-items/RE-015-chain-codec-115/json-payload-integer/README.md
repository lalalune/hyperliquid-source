# RE-015 #3909 • constants • integer payloads for chain unit variants

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base ca6c1a66b31c48a2c9875894f94f26e1e4e9d29d.

## Reproduce

From repository root with rustc 1.95.0, Python 3.12.3 and Capstone 5.0.7

    d=research/work-items/RE-015-chain-codec-115/json-payload-integer
    bash "$d/check.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Only independent Rust executes. offline.log preserves input hashes,
locked tests, two optimized diagnostic builds checked by cmp, static
ELF VA disassembly with FDE bounds and bytes, relocation offsets,
fixture hashes and counts. Local build paths shortened. Replay uses
the sibling syntax dispatch and the type and unit-object probes.

## Evidence

Calls 0x1d7722d/295 and 0x3ef2d0d/d75 enter [0x1d76380,0x1d76506)
and [0x3ef2440,0x3ef25c6). Minus commits one byte and clears edx.
The scanners advance +0x28 before classifying the first digit. Missing
and bad first bytes use current position codes 5 and 13. After zero,
another digit reaches code 13 via peek without moving the cursor.
The guard admits one more digit through quotient 0x1999999999999999
with remainder 5. Overflow takes an indirect edge outside this claim.

At 0x1d75ea0 and 0x3ef20f0 dot and exponent markers divert before
integer classification. Positive inputs keep tag 1. The sign flag of
negated magnitude selects tag 2, including i64 minimum. Negative zero
and larger negative magnitudes instead take float conversion. Tag 3
returns an error directly. Other tags pass through 0x64e1350 to
0x5c50d80 then 0x5c54bd0. The sibling type packet establishes the
expected unit and correction handoff. The table at 0x945134 maps
1/2 to two decimal routines via 0x64e0a98/0x64e0bc8. Both use the
same 100 pairs and template at the reference from 0x5c4f55d.

## Implementation and comparison

MIT src/node115-chain-name-codec now returns positioned InvalidType
for representable integers and propagates syntax through both APIs.
Previously these inputs returned None. The static oracle uses canonical
decimal input as rendered digits, with the target templates and tags.
It checks 168160 full diagnostics and 5340 syntax tuples over both
sites, five key encodings, two offsets, boundaries, every byte after
minus outside digits and all leading-zero continuations. Nine mutations
rejected. All 19 tests passed. Sibling check.sh replays passed for
json-payload-type, json-payload-syntax, json-unit-object and json-quoted-value.

No target execution, byte identity, masks, window or gate claim.
Full formatter internals, allocation, floating conversion and unwind
remain open. Next trace missing fraction and exponent digits and
out-of-range conversions through the same reader.
