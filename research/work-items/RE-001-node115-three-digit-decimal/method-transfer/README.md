# RE-001 #3906 Foundation — what reaches the :method output?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 60ec7a248f7f44130c846f712942d8bd621179e3.
Previously src/node115-three-digit-decimal/lib.rs classified values only.
The new independent write_method_header projects output at the caller before
cleanup. Scratch bytes and allocation identity are explicit synthetic inputs.

## Reproduce

From the root on Linux x86-64 with Rust 1.95.0 and GNU binutils as in raw.txt

    d=research/work-items/RE-001-node115-three-digit-decimal/method-transfer
    bash "$d/replay.sh" >work/method.log && diff -u "$d/raw.txt" work/method.log
    cargo test --offline --locked --release --manifest-path src/node115-three-digit-decimal/Cargo.toml

Only locally compiled Rust runs. No dependency changes. The four existing tests
passed. The final assertion failure in raw.txt is required for the negative test.

## Evidence

Linked VAs. FDE 0x17985c0..0x1798ad5 calls through 0x64e24c8 at
0x1798821. RELATIVE resolves to 0x2e4fe40..0x2e5014e. The caller copies
16+8 bytes on success and writes 3 at +64. Inner 11 takes 0x179869d
and writes only 7 and 8 at offsets 0 and 64 before releasing the value.
Standard arms set one byte. Inline helper 0x2e54570..0x2e548f4 returns
a success flag followed by 15 character slots and a length byte. The
0x2e500ae copy skips that flag. The caller-visible inline tail retains
scratch bytes 17..23. At length 15 the long arm stores tag 10, allocation
address and length at 0, 8 and 16. The table at 0x61a00c (same file offset)
maps admitted bytes to themselves and other bytes to zero.

## Implementation and comparison

raw.txt records FDEs, relocation, focused caller and full helper disassembly.
transfer.rs independently indexes each output byte from these stores.
34,827/34,827 cases passed, including all nine standards, empty, all 256
substitutions at each position for lengths 1..16 in lowercase x strings,
and length 257. Zeroing table entry 120 in a temporary copy broke comparison.
These are static expectations. No target execution, byte comparison, masks,
two-build measurement, allocation failure, cleanup or ABI equivalence.
No registration or gate requested. Next connect the name jump table to the
value writers and distinguish empty names from unknown pseudo-headers.
