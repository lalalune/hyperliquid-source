# RE-001 #3906 Foundation — literal prefix integer and raw string scan

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3c9ac73138683980666eeb912f5d823747dfca48 accepted separate slices.
Independent Rust header_integer and literal_input in
src/node115-three-digit-decimal/lib.rs (SHA-256 6231850ec138ee91aeacda54c4ab968673f13006e4a4d61c882e53e80d37be26)
now recover their offsets from literal input. Cargo.lock unchanged.

## Reproduce

Linux x86-64 repository root. Only local Rust checks execute. Tool versions,
FDEs and linked VA disassembly in raw.txt.

    d=research/work-items/RE-001-node115-three-digit-decimal
    for s in literal-input release-dispatch ordinary-name standard-name ordinary-value pseudo-dispatch method-transfer; do
        bash "$d/$s/replay.sh" >"work/$s.log" && diff -u "$d/$s/raw.txt" "work/$s.log" || exit 1
    done
    cargo test --offline --locked --release --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence

0x177bb17 computes 4+2*flag (modeled flag 0 or 1) for 0x177b320.
Its complete FDE and byte reader 0x17ab010 are included. The mask is
the inverse of the shifted low byte of 255. Saturation starts four
possible continuation reads. The first addition is byte-wide, bounded
by 127+127 for these widths. Shifts 7,14,21 feed a 64-bit sum.
Each byte advances the offset before testing its high bit. Exhaustion
writes code 1 and a fifth byte with high bit set writes 11 even if more
input remains. Success writes a qword at +8. The caller stores errors
at +0 and tag 8 at +64.

Nonzero indexes enter 0x177b6c0. Zero selects 0x177be90 twice at
0x177bb80 and 0x177bbb2. The initial empty check stores word 1 (error
tag 1, code 0). Seven-bit length decoding precedes a remaining-size
check with code 2 at 0x177bf17. The high bit selects 0x177c139 only
after that check. Raw payloads advance the scan at 0x177bf56 and
record prefix and payload lengths. Both successful scans lead to
rewind at 0x177bd51, two materializations and the direct header call
at 0x177bde5. Raw slices describe the scan before rewind. The returned
offset must not be substituted for the post-materialization cursor.

## Implementation and comparison

check.rs uses extracted shift, mask and error immediates with a separate
fixed-lane sum and first-terminator search. All 2556675 integer result
and offset checks passed across three widths, nonzero initial offsets,
every byte pair and structured longer tails with truncation and trailing
bytes. All 28 literal cases passed including 127/128 boundaries. Changing
shift 21 to 20 and changing missing-string code 0 to 1 both failed.
Six previous replays matched, four crate tests passed.

Partial static semantics. Indexed lookup, encoded decoding, logging,
backing buffer mutation, allocation, descriptor ownership and unwinding
remain outside this scan. No compiled comparison or normalization.
Existing h2 dependency windows include 0x177b320 and 0x177bb00. No
registration or gate request. Next trace the raw split through
0x177b440 and 0x177b570 including the offset reset at 0x177b598.
