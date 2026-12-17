# RE-012 #3921 position iterator initialization

Info API, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bfc7ffdc002fb457317b8d2f1e527c62c77ada43. Previously callers
supplied spans or a ready cursor. Independent MIT position_input.rs
now maps the four resolved account words to all nine input words.

## Reproduce

From project root on Linux x86-64, with versions in offline.log

    d=research/work-items/RE-012-position-integer-115/position-input
    python3 "$d/check.py" | cmp - "$d/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/position_input.rs "$d/driver.rs"

Uses grouped-flat/check.py for static records and rustc 2021 rlib
comparisons. Its standard preamble also hashes unrelated risk inputs.
No Cargo or lock changes. Only synthetic Rust executes.

## Evidence

readelf -wf confirms [0x2b91f90,0x2b92582), Capstone covers the
extent at VA minus 4096. Focused objdump bytes in offline.log.
NEG overflow at 0x2b920c6 selects exactly the signed minimum.
SETNE on the root gives both cursor tags. Null skips the count load
but preserves the height word. Otherwise, for nonempty flat input,
CMOVAE subtracts capacity at most once. JA after subtracting space
to the end selects wrap only on strict excess. Paired LEAs multiply
indices by 72. Stores from 0x2b921f4 include duplicate end and base
even for flat input. RSI at 0x2b92272 points at these words for
0x2370ff0 whose first loop distinguishes tag 2 at 0x2371030.

## Results and limits

6308/6308 nine-word comparisons at each of opt 0 and 3 against
independent register and unsigned flag equations. All seven mutations
diverged. Includes empty, exact end, wrap, high-bit neighbors,
null and malformed headers. Wrapping arithmetic on corrupt words
describes registers only. No address dereference, allocation validity,
lookup, context selection or downstream behavior claimed here.
No machine identity comparison, masks, placement or gate. Next bind
the four captured words and consume the initialized ranges and trees.
