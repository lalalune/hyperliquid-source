# RE-001 #3906 Foundation — ordinary header value scan and output

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base dcbb54f51ac3bbe99af1ff3bfcab35c3098db3ff. Ordinary names previously
stopped at the dispatcher boundary. Independent write_ordinary_header
in src/node115-three-digit-decimal/lib.rs now projects the continuation
given a name helper result. Cargo.lock unchanged.

## Reproduce

Repository root, Linux x86-64, Rust 1.95.0, GNU binutils 2.42, GNU od

    d=research/work-items/RE-001-node115-three-digit-decimal
    for s in ordinary-value pseudo-dispatch method-transfer; do
        bash "$d/$s/replay.sh" >"work/$s.log" && diff -u "$d/$s/raw.txt" "work/$s.log" || exit 1
    done
    cargo test --offline --locked --release --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence

raw.txt records FDEs and linked VAs. In 0x17985c0..0x1798ad5 the
0x1798690 call resolves through 0x64e24d0 to 0x2e51760..0x2e5185e.
Helper tag 3 from the nested call yields result word 1, rejected at
0x1798696. Otherwise bytes +8..+39 supply the parsed name, including
opaque padding. At 0x1798706 unsigned bytes above 31 pass except DEL.
Tab alone passes below 32. Rejection stores (7,8) at offsets (0,64).
A nonzero parsed first word adds a slot +32 call at 0x1798731 before
value cleanup. Name-helper error skips that call.

At 0x17988eb zero length selects the RIP-relative table, pointer 1 and
owner word 0. Otherwise allocation and memcpy precede the low bit test
at 0x1798920. For even pointers the final word sets bit zero. For odd
pointers it keeps the pointer. At 0x1798940 the caller writes 32 name
bytes, table, data pointer, length, final word and tag zero, then calls
the value and input name slots. Table and owner roles are inferred.
The three slot +32 relocations resolve to 0x161bce0 (empty), 0x161c4c0
(even) and 0x161c3f0 (odd). Callback behavior remains unresolved.

## Implementation and comparison

Replay reads the three immediates and signed RIP displacement at text
file offsets VA minus 0x1000 and obtains the two addends from RELATIVE
records. value.rs checks all 65 output bytes, rejection cleanup decision
and logical copy slice. 394,770/394,770 passed across empty, every byte,
every pair and two 4097-byte inputs, three name outcomes and both pointer
parities. Odd is a synthetic branch control with no reachability claim.
Changing tab to 8 and swapping table addends each failed as expected.
Both prior replays matched and four crate tests passed. Static expectations
only, local Rust execution. No allocation failure, unwind, real callbacks,
two-build or compiled comparison, masks, registration or gate claim.
Next recover the nested name classifier reached through 0x64e2548.
