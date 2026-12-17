# RE-012 #3921 Account summary passes

Info API Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 93a280804388d6d066e0bcbdc3ea7c6c886310d5. Independent MIT
src/node115-position-integer/summary_fold.rs replaces three supplied
blocks with an ordered logical row replay. No Cargo graph changes.

## Reproduce from repository root

    d=research/work-items/RE-012-position-integer-115/summary-fold
    python3 "$d/check.py" | cmp - "$d/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/summary_fold.rs "$d/driver.rs"

Linux x86-64 versions, input, expected and source hashes in offline.log.
Uses grouped-flat/check.py for static readelf, objdump and temporary rustc
2021 rlibs at opt 0 and 3. Only synthetic Rust runs.

## Observed edges and interpretation

ELF VAs, code offsets subtract 4096, read-only table offset equals VA.
FDE and relocation records and focused bytes are in offline.log. The
three calls through 0x64e6d20 at 0x2b9201f/3b/57 send (1,1), (0,1),
(0,2) to [0x3beb980,0x3bebd62). Account +72 seeds both signed sums.
At 0x3bebb13 the include byte or zero tag admits a row, even zero size.
Multiply-high and shift reduce its key modulo 10000 before reading
mark +32 at stride 96. Bounds writes all four partial words at
0x3bebd33 before the nonreturning call. Other stops have no such claim.

Slot 0x64e95d8 leads to [0x448b800,0x448b967). Signed product checked
after mark sign guard. Table 0x7cf4cc selects division for 1 even
before tag-one override, and descriptor + inclusive margin leaf for 2
(position +56, magnitude, slots 0x64e6dc0 and 0x64e8ba8). Neither reads
the cap byte. Reuses tier-binding, validated margin ranges and leaf A.
Tag one adds signed +8 and selects the positive part. The fold consumes
the optional offset only with the presence byte, adds signed, unsigned,
unsigned and signed lanes in order and clamps each overflow separately.

## Results and gaps

Previously account-response supplied 12 raw words. Python uses the
extracted reciprocal and jump entries, reverse inclusive selection and
unbounded integers. Both builds match 3000/3000 complete outputs including
1535 successes, six stop classes and ordered returning diagnostics.
All 11 single-source changes diverge. Counts and examples in offline.log.
Flat wrapped tier fixtures here. Tree, account iterator integration and
downstream rendering require separate comparison. Assumes stable valid
snapshots and returning diagnostics. No native ABI, cleanup, machine
identity, masks, placement or gate. Next bind the same account image to
summary traversal and account_response.
