# RE-004 #3908 — which pair key accompanies the batch scalars?

Assets, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6058f0fcdd38f7886cdec3e58add2786a6750de1`. Independent MIT Rust in
src/node115-spot-scalar-conversions/src/lib.rs. This binds the previously
opaque batch metadata lookup and string selection to the same pair index
as the quantity projection. Only empty and singleton tables are modeled.

## Reproduce

From root run
`bash research/work-items/RE-004-node115-spot-amount-batch-handoff/pair-key/replay.sh`.
See offline.log for static ELF reads, FDEs, bytes, versions, hashes of
source, Cargo.lock and output streams. Rust edition 2024, host default
linker. Only independently built Rust and offline checks run.

## Evidence

ELF VAs, .text offset VA minus 4096. Both FDEs decode fully. The
dual-divisor-consumer provenance applies up to the RSI argument.
At 0x2a80cc4 in [0x2a80cb0,0x2a8113f), R12 is the pair index. RDX
becomes the base token from the first word of its 32-byte row. RSI
addresses metadata +0x48 and RDI is scratch. The call at 0x2a80d47
uses slot 0x64e5a60 with RELATIVE addend 0x3c087b0.

The helper [0x3c087b0,0x3c08902) also appears in
RE-009-node115-snapshot-tag-one-singleton. Lengths at +16 and +160
select the two singleton paths. A first miss returns tag 2. With a hit
at row +8, row +16 must match second row +152. A missing link or
unmatched side yields tag 3 with detail 4 or 2 respectively. Matching
base at +24 wins tag 0 even if +56 also matches. Otherwise +56 wins
tag 1. Only tags below 2 initialize the full identifier word.

This caller routes both misses to the original pair at 0x2a80d9e.
For hits, MUL overflow at 0x2a80d62 selects MAX via 0x2a810e4.
The side addition saturates on carry. SUB of -100000000 takes JB for
values below 2^64-100000000, otherwise ADD and CMOVB saturate.
The subsequent subtraction at 0x2a80dd4 therefore caps the displayed
suffix at 18446744073609551615, including when multiplication alone fits.

The literal case copies eight bytes at 0x7db4e1 and one at 0x7db4e9.
The other cases load @ or # and a u64. The template c0 c0 00 and slots
0x64dfee8, 0x64df6c8 and 0x64df6e8 select the character, decimal and
format callbacks also identified in RE-009-node115-snapshot-key-format-callbacks.
The string triple goes to output +16 through +39. Text is inferred
under successful formatting and allocation.

## Implementation and comparison

Change types: non-ui
Proof of change: before.log records the absent API. batch_asset_key shares
the route and pair read with batch_scalars. It projects a key independently
of later decimal validation. The replay reads synthetic row fields using
decoded memory displacements and compares the resulting key text.
Test results: 5004/5004 per opt 0 and 3. Includes all singleton equality
combinations, empty tables, tag and bounds stops, high-bit keys, and
neighbors of both overflow thresholds. Side swap fails 90 and wrapping
fails 144 per build. Earlier scalar replays and three Cargo tests pass.
Runtime logs: before.log and offline.log.

## Results and limitations

No captured execution, compiled identity, masks, registration or gate.
The two-row pair fixtures exercise # via hits only. A fallback pair
index at or above 100000000 is static evidence only. Multi-entry hash
lookups, allocator errors, ABI ownership and persistence remain open.
Next bind the first multi-entry probe at 0x3ed2180 to the same key path.
