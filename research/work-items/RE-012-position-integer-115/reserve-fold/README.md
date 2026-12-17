# RE-012 #3921 Mode-four account word and returning diagnostics

Info API, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0ade06f7ae6e18e10a5e7368d5d8ce5d228112df.
Independent MIT Rust in src/node115-position-integer/reserve_fold.rs.
Reuses SPECIAL from node115-quantity-source (HL115-062, #4403 credit).
That logical reader stops at diagnostics. This projection continues after
returning handlers and records ordered effects including reserve reads.

## Reproduce from root

    d=research/work-items/RE-012-position-integer-115/reserve-fold
    python3 "$d/check.py" | cmp - "$d/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/reserve_fold.rs "$d/driver.rs"

Only temporary Rust executables on synthetic inputs. Uses grouped-flat/check.py
for static ELF records and rustc 2021 builds. Tool versions, hashes, raw
instructions, FDEs, relocation records and results are in offline.log.
No Cargo changes, compiler placement, masks or gate request.

## Observations and interpretation

ELF VAs, text offsets subtract 4096. Caller 0x2b9207b through 0x64e5078
passes owner and copied 20-byte key to 0x446bdd0. Mode 4 via 0x64e6d20
selects filtered 0x3beb980 and 0x448b800 jump table entry 0x448b868.
CMOVB caps the u32 divisor with the unsigned byte from owner+0x509.
Both DIV widths require nonzero divisors. The overflow paths at
0x3bebc43 onward call through 0x64e4ea8 and saturate three lanes in
order. Even the unused magnitude lane can report. The JS at 0x446be47
rejects requirements above signed maximum before reserve access.
At 0x446bed5 signed subtraction overflow necessarily wraps positive
because the subtrahend is nonnegative. SETNS then selects MIN via
MAX+1. After reporting, control rejoins the address predicate. Both
predicate calls target registered 0x421a520. The harness derives all
eight comparison pairs from RIP operands and checks zero tail padding.
Ordinary keys still look up a reserve for nonpositive differences.
CMOVLE then CMOVB clamp before and after unsigned reserve subtraction.

## Results and limits

2128/2128 per opt 0 and 3 against Python arbitrary precision results
and ordered event traces, including 1280 single-bit neighbors and all
eight exact keys. Nine source mutations detected. Assumes stable selected
rows and returning diagnostics. Division, bounds, product and conversion
stops abstract native exceptional exits. No handler internals, lazy state,
map probing, native execution or whole-function byte match claimed.
Next join the distinct address lookup and cursor to the tenth response lane.
