# RE-001 #3906 Foundation — ordinary name admission through value cleanup

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e078ebe07669944f073acb96b47e45d7e5b8145d required precomputed
name descriptors. Independent write_named_header in
src/node115-three-digit-decimal/lib.rs now accepts name bytes and connects
the standard lookup to write_ordinary_header. Cargo.lock unchanged.

## Reproduce

Repository root on Linux x86-64. Versions in raw.txt. Only local Rust
runs. Python and GNU binutils statically read the target.

    d=research/work-items/RE-001-node115-three-digit-decimal
    for s in ordinary-name standard-name ordinary-value pseudo-dispatch method-transfer; do
        bash "$d/$s/replay.sh" >"work/$s.log" && diff -u "$d/$s/raw.txt" "work/$s.log" || exit 1
    done
    cargo test --offline --locked --release --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence

raw.txt retains the linked VA FDEs, calls, RELATIVE addends, both full
helper disassemblies and translation bytes. Text offset = VA minus 4096.
0x1798690 via 0x64e24d0 reaches 0x2e51760. At 0x2e5176e the signed
displacement selects 0x619730 (rodata offset equal to VA). The call via
0x64e2548 reaches 0x2e54310. Empty or above 65535 returns tag 3 at +16.
Lengths 65..65535 return original pointer and length with tag 0, checked
bytewise against the table at 0x2e517cd. Shorter nonempty names translate
in groups of four and a tail before lookup through 0x64e8978. A hit writes
ID and tag 2. A miss scans for zero (scalar or aligned word pairs and
scalar finish), yielding tag 3 on zero or scratch slice and tag 1 otherwise.

Every accepted table byte maps to itself, including 0x22 at 0x619752.
No standard key includes zero or exceeds 35 bytes (see ../standard-name).
This permits a single admission predicate before the Rust lookup.
Tag 2 writes zero at helper output +8 and ID at +16. The caller copies
the remaining opaque bytes too (../ordinary-value/raw.txt at 0x17986c0).
Tags 0 and 1 after validation allocate and copy, then select the descriptor
by pointer parity at 0x2e517fb. Only this custom case requires parsed-name
release on later value error. Tag 3 skips value admission.

## Implementation and comparison

check.rs independently applies the target table, lookup dictionary,
length immediates and descriptor relocations to model the two paths.
draft.txt records the first failed draft excluding quote. The corrected
range passed 2264424/2264424 checks on copy decisions, cleanup and all
65 bytes. Cases include every byte at every position for lengths 1..66
in x-filled names, all standard keys, empty, lengths 65534..65537 with
and without trailing zero, both pointer parities and valid/invalid values.
Zeroing the quote entry or lowering the ceiling failed as expected.
Four prior replays matched and four crate tests passed.

Logical normal-return projection only. Scratch is synthetic, allocation
tokens assume success and odd pointers are branch controls. No allocator,
callback execution, unwind, two-build comparison, masks, new registration
or full gate claim. Next trace the slot +32 release at 0x161c4c0 for
even custom name allocations on value rejection.
