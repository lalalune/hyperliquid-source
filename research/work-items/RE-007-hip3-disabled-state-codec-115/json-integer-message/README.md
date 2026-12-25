# RE-010 #3920 HIP-3 integer invalid-type display

DEX registry, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 19c5d5dc6f37d25d69e00e67f5313a76be4d2dab plus this change.
Change types: non-ui.

## Reproduce

From root at this revision with Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 and existing Cargo.lock. Static target reads only.

    c=src/node115-hip3-disabled-state-codec
    q=research/work-items/RE-007-hip3-disabled-state-codec-115/json-integer-message
    python3 $q/replay.py | cmp - $q/offline.txt
    cargo test --locked --offline --manifest-path $c/Cargo.toml
    cargo clippy --locked --offline --manifest-path $c/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $c/src/lib.rs $c/tests/numeric.rs $q/probe.rs

## Evidence

Runtime logs: offline.txt includes selected full ELF VA FDEs with raw
bytes, body hashes, signed table entries, relocations, templates, digit
data, source and newline-delimited case and answer hashes.
Sibling json-number-callback establishes the tag and payload. See
json-unit-message for the two unit methods and outer formatting path.
The 0x5c4f380 table directs tag 1 to 0x5c4f537 and 2 to 0x5c4f49f.
Both load +8 and converge at 0x5c4f551 with template 0x44c06b.
Slots 0x64e0a98 and 0x64e0bc8 select 0x1689420 and 0x1689590.
The latter conditionally negates for magnitude and tests the original
sign at 0x168966f. The former always passes 1. Slot 0x64dfa00
selects 0x167e9d0, choosing minus when that argument is zero.
Default format inferred from unadorned template markers.

## Implementation and comparison

Proof of change: src/lib.rs previously exposed only kind and bits.
integer_type_message returns allocation-free Display for integers and
leaves floats to a separate path. tests/numeric.rs distinguishes identical
bits with opposite interpretations. The offline oracle reconstructs
four-digit chunks using the multiply and shift constants from both
bodies and digit pairs at 0x46ea12, cross-checking decimal magnitude.
The independent Rust probe enters via all four enum keys. Cases include
powers of two and ten and neighbors, both integer limits, leading zeros,
negative zero, decimal, exponent and overflow handoffs.

## Results and limitations

Test results: 32 Rust tests, Clippy, rustfmt and repeated replay passed.
2668/2668 at each opt level 0 and 3. Forced unsigned, forced signed,
zero suppression and digit substitution change 1308, 24, 4 and 1108
answers respectively. No masks, compiled comparisons, registrations
or gate claims. No native allocation, arbitrary format flags, cleanup
or ELF identity claim. Next trace the finite tag 3 formatter through
0x64e13d0 and the 0x430e03 template.
