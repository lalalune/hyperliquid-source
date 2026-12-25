# RE-001 #3906 Foundation indexed header lookup

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3a162eab121f6c588e40927eeb04a9f004a9d0ef stopped at an index.
Independent HeaderRing::lookup in src/node115-three-digit-decimal/lib.rs
bb492cfe013881f2ba62a92d303425570c78ac7b8bbc64e0803dcc2259800982
projects the selected static fields or dynamic source address. Lock unchanged.

## Reproduce

From Linux x86-64 repository root, using versions in raw.txt. Only local Rust
runs against synthetic inputs. The target is read as ELF data.

    p=research/work-items/RE-001-node115-three-digit-decimal
    bash "$p/index-lookup/replay.sh" >work/lookup.txt && diff -u "$p/index-lookup/raw.txt" work/lookup.txt
    cargo test --release --offline --locked --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence

raw.txt includes ELF loads, FDEs, linked VA disassembly of the complete
lookup and the nonzero index call at 177bb47 with context +16. The 61
signed offsets at 482198 dispatch after subtracting one. oracle.py follows
each branch to 177bace, recording index, destination, +64 tag, numeric
payload and text hex. Names are inferred from the sibling header writers.
Tag 0 takes the ID from +8 and value pointer/length from +40/+48.
Tag 3 uses the low byte at +0, tag 7 the status there and tags 2/4/5
the span at +8/+16. Inactive words and padding are excluded.

At 177b6f8 subtract 62, reject offsets at or beyond length (+24),
add head (+16), subtract capacity (+0) once when the unsigned sum reaches or passes
the end of the ring, then multiply by nine and shift by three. The
base (+8) plus this displacement feeds 177e900. Index zero and misses
write code 5 and tag 8 at 177b729. The literal caller bypasses zero.

## Comparison and limits

61/61 rows matched. 338100/338100 dynamic and error checks passed using
modulo for valid rings through capacity 32, including empty, full, wrapped,
synthetic wrapping addresses and maximum index. Wrong ID for row 19,
one changed byte in row 16 and 64-byte stride all failed as logged.
No clone, allocator, original ABI, compiled equality, relocation closure,
normalization, registration or gate claim. Next connect the value split
and indexed dispatch, including errors before the split.
