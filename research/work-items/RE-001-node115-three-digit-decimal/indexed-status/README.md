# RE-001 #3906 Foundation indexed status replacement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 648bda77c8ca9cbcaed90cb7eb287b3811d5ff3e returned a dispatch
for static status rows. Independent src/node115-three-digit-decimal/lib.rs
87dc9426bff026fdfa8d00c185f436bb117fef166ad71dd469e4690e0ef24001
now projects their replacement, error output and input release.
Cargo.lock unchanged.

## Reproduce

Repository root, Linux x86-64. GNU od and binutils, rustc as in raw.txt.
Only the reconstructed Rust runs. Sibling checks use Python 3.12.3 and
Capstone 5.0.7.

    d=research/work-items/RE-001-node115-three-digit-decimal
    for s in "$d"/*/replay.sh; do
        bash "$s" >work/current.txt && diff -u "${s%/*}/raw.txt" work/current.txt || exit 1
    done
    cargo test --offline --locked --release --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence

See raw.txt for FDE ranges, linked ELF VAs, selected bytes and relocations.
Text offsets subtract 4096, read-only jump table offsets use identity
mapping per index-lookup LOAD records. For indices 8..14 the sibling
index-lookup and indexed-value checks establish tag 7 and selector 6 at
177bd0b. The signed offset at 48618c + 24 leads to 1798020. Only length
three reaches the byte checks. Unsigned low byte of first minus 58
must be at least 247. Both remaining bytes minus 48 must be below ten
after wrapping. At 1798190 the three contributions combine into a
little-endian word and tag 7. At 1798061 failure writes just byte 8
and tag 8. Reusing the literal status failure mapping would write 7
in the first byte. Both returns pass 17981e7 and release the frozen
descriptor via 6404190 to 161cf00 as established in indexed-ordinary.

## Results and limitations

check.rs compares to the instruction predicates and stores using twelve
immediates read from the authenticated file. It checks the whole output
with sentinel fill, return, tail cursor, capacity, length and ownership.
All 256^3 triples passed for index 8 with 900 accepted. Another 378
cases (seven indices, three prefix forms, two owners, nine values)
included 84 successes. Five exclusions preserved both arguments.
Changing the leading threshold, failure byte or hundreds multiplier
failed at 000, three NULs and 100 respectively. This covers raw static
status replacement only. No dynamic clone, encoded payload, unwind,
concurrency, compiled comparison, normalization, registration or gate
claim. Next trace the indexed method helper and its ownership exits.
