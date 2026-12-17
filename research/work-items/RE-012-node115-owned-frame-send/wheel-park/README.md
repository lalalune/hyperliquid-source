# RE-012 #3911 | Which occupied timer slot bounds a TCP park?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c49ccc8bafed552e47660114aabdbbb4c8bb14f2.
Independent Rust in src/node115-owned-frame-send/lib.rs and tests/wheel.rs.
Cargo.lock unchanged.

## Reproduce

From root run bash research/work-items/RE-012-node115-owned-frame-send/wheel-park/run.sh
with rustc 1.95.0, GNU binutils, Python and Capstone. Versions and
source hashes in tests.log and static.log. before.log records cargo +1.95.0
test --offline --locked --manifest-path src/node115-owned-frame-send/Cargo.toml
--test wheel on base plus tests. Only local Rust probes execute.

## Evidence

ELF VAs, text file offset VA minus 4096, rodata identity. static.log
contains both complete FDEs and the call at 0x5cfdd56. At 0x5cf6390 a
nonzero head (+16) returns level and slot zero with elapsed (+8). Tail
alone (+24) reaches the assertion at 0x94d9d2. Otherwise six calls in
order use level stride 0x410, stopping on the first present tag.
At 0x5ce2a80 occupancy +0x408 gates the level exponent at +0x400.
For valid levels 0 through 5 the divisor is 64 raised to that level.
ROR and TZCNT select the first occupied slot starting at the quotient.
Carry at 0x5ce2b38 precedes masking. The aligned period plus slot offset
must strictly exceed elapsed or a full period is added, with carry
diagnosed at 0x5ce2c2a. The Rust errors expose those exits.

## Comparison and limits

864/864 static comparisons (416 distinct input triples, repeated
boundaries and two profiles). Seven instruction mutations reduce
agreement. The caller test passes pending and occupied ticks through
park_timer and park_io. 39 tests per profile, strict Clippy, allocator
probes and previous replays pass. The snapshot assumes canonical levels
and exclusive access. No list traversal, lock contention, diagnostic
formatting, timer removal or actual kernel wait.

Two offline release rustc builds with overflow checks produce identical
337-byte method sections. compiler.hex contains only compiler output.
result.json records unequal extents against both the 237-byte selector
and 566-byte level helper. Combined snapshot ABI, no aligned comparison,
no masks, four unresolved relocations per build. Existing dependency
windows node115-vendor-5cf6390 and node115-ovf-vendor-5ce2a80 retain
their credit. No placement or gate requested. Next trace the wake tick
into timer removal and waker dispatch at 0x5ceaa20.
