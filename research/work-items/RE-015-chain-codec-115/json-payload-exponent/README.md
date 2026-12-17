# RE-015 #3909 • constants • chain unit number suffix errors

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 20c7fad5480a09338403a9bff80e9d6e32e80bbf.

## Reproduce

From repository root with rustc 1.95.0, Python 3.12.3 and Capstone 5.0.7

    d=research/work-items/RE-015-chain-codec-115/json-payload-exponent
    bash "$d/check.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Only reconstructed programs run. offline.log includes source and lock
hashes, tests, optimized build digest after two builds compared by cmp,
ELF VA disassembly and FDE bounds, relocation offsets, factor bytes,
boundary search results, fixture digest and counts. Build paths shortened.
Replay imports the integer packet's site and scanner checks.

## Evidence

At 0x1d75f69 and 0x3ef21b9 the decimal point advances the reader.
No following byte selects 5. A nondigit before any fraction digit
selects 13 via peek, leaving that byte unread. Fraction digits extend
the unsigned significand while decreasing the scale. Both direct and
post-fraction exponent calls reach [0x1d76760,0x1d769e8) or
[0x3ef2820,0x3ef2aa8). These commit e/E, an optional sign and the
first available byte before testing it. EOF and invalid digit use
current position with codes 5 and 13.

At 0x1d76800 the cursor advances before the 2147483647 guard.
Overflow jumps through 0x64e1348 to 0x5c525c0. Negative exponent or
zero significand consumes remaining digits and produces signed zero.
Otherwise code 14 uses 0x5c52670 and the json-reader-position helper
at 0x5c56920 immediately, even with unread digits. Within i32,
positive effective scales above 308 fail for nonzero magnitude.
The 0x64e1330 slot resolves to 309 binary64 factors at 0x945558.
At 0x1d768ff the product is checked against infinity. The sibling
integer packet establishes error propagation through both unit readers.

## Implementation and comparison

MIT src/node115-chain-name-codec previously declined every decimal and
exponent. It now reports positioned suffix errors for u64 significands.
The upper bound at scale 288 is finite even for u64 maximum. Rust uses
20 decimal factors for 289 through 308. Python verifies all target
factors against rounded integer powers and searches each transition
using the actual table. This assumes default binary64 rounding.

Both sites, five key encodings and two offsets cover missing digits,
every invalid first byte, signs, scale transitions and i32 overflow
with extra digits. 130040 error tuples matched (520 EOF, 127600 invalid,
1920 range). The log's 1960 category-zero cases assert only that the
model declines finite values. Four mutations rejected. 20 tests passed.
The sibling integer, type, syntax, unit-object and quoted-value probes
are replayable with their check.sh scripts.

No captured execution, normalized or raw compiled identity, new window
or gate claim. Finite diagnostics, significand overflow, huge fraction
counter traps, allocation and unwind remain unresolved. Next trace
float tag 3 through 0x5c55110 including negative zero.

At base 20c7fad5480a09338403a9bff80e9d6e32e80bbf all five sibling
replays and make verify passed. make catalogue-check reported
"Stale catalogue: README.md; run make catalogue" (Makefile:32).
git diff --exit-code HEAD -- README.md was clean. Shared files untouched.
