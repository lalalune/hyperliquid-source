# RE-001 #3906 Foundation — pseudo-header dispatch and value disposition

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 385596de8e3831d8d1c0ac583192e4671a04d5b3. The earlier separate
writers in src/node115-three-digit-decimal/lib.rs lacked a dispatcher,
empty-name result and location of the value callback. Independent Rust
write_pseudo_header connects them for normal returns with live descriptors.

## Reproduce

From repository root with the unchanged crate lockfile, Rust 1.95.0,
GNU binutils 2.42, Python 3 and Capstone 5.0.7 on Linux x86-64

    d=research/work-items/RE-001-node115-three-digit-decimal
    bash "$d/pseudo-dispatch/replay.sh" >work/pseudo.log && diff -u "$d/pseudo-dispatch/raw.txt" work/pseudo.log
    bash "$d/method-transfer/replay.sh" >work/method.log && diff -u "$d/method-transfer/raw.txt" work/method.log
    cargo test --offline --release --locked --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence

raw.txt contains linked VA disassembly and FDEs. At 0x17985c0 the
output, name and value arrive in rdi, rsi and rdx. Zero name length
branches to 0x1798685 (0,8). A leading colon selects the signed offsets
at 0x486238 (file offset identical) by unsigned length minus five.
names.py follows each comparison chain in the caller (file offset VA
minus 0x1000) to manually identified terminal blocks. Lengths six and
eight go directly to (9,8), as do mismatches and out-of-range lengths.

The status call 0x17989a6 and method slot 0x64e24c8 converge on
0x1798a31 for success and 0x17986b8 for errors. Both invoke value slot
+32 before name slot +32 at 0x1798a43. The four text arms share
validator slot 0x64dfca8 via helpers 0x1798c00 and 0x17a0950. On
failure the helper invokes the value slot at 0x1798c4f or 0x17a099c.
On success the caller copies the descriptor and skips value cleanup.
Release and transfer are interpretations of these calls and stores.

## Implementation and comparison

check.rs uses the extracted names with store expectations read from the
terminal blocks. All 34,611 cases matched across 65 bytes and disposition,
including each single-byte substitution, colon runs of lengths 0..16,
and values 204, FF hex and empty. Ordinary names return None unchanged
as a scope boundary. Flipping the path immediate in memory at 0x1798612
made the comparison fail as required. Existing method replay unchanged,
four crate tests passed. Only local Rust executed. No target execution,
compiled comparison, masks, two-build identity, callback body, unwind,
allocator or whole-ELF claim. No registration or gate requested.
Next recover the ordinary value scan and descriptor construction after
the name helper returns at 0x1798696.
