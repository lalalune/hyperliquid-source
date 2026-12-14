# RE-002 · MessagePack error cleanup in node #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [first locality comparison](../RE-002-node115-rmp-inner-fields/)
missed 440 cleanup calls. At offset 25 from the callee start the
compiled source loaded a qword through RDI+8. The other code generation
variant computes the address of that field. Taking both destructor
addresses in the original locked harness and compiling the library in
one code generation unit reproduces the second instruction sequence.
This is a way to obtain the two function bodies. It does not establish
which source expression or compiler options the original project used.

## Complete functions

All fifteen 56-byte error destructors match without masks. The
[report](linked-comparison.json) gives each placement, source digest
and result. The [seven-way switch tables](linked-tables.bin) match
420 additional bytes of read-only data, separate from the code totals.

* Match the entire compiler section outside its three relocation fields
  against authenticated ELF frame extents. Require eight hits for the address variant and seven for the load.
  Resolve the deallocator using the prior independent jemalloc binding.
* Resolve every one of the four allocator slots and the unwind reference
  in the 209-byte I/O destructor and the 206-byte version taking a value.
  All 34 address and 77 value copies match unmasked. 110 were already
  complete. At 0x1778770 the original Wave 4 compiler section is identical
  to the value probe (SHA-256 `6c14f86eba60f472ef9f3b164da6b18562d845810ef9028d9f42dff7d95bc52f`).
  Its [206 linked bytes](io-code.bin) retain their existing constants
  attribution and are excluded from dependency totals.
  Select the closest full I/O body by absolute address distance.
  The caller at 0x4e4dcb0 reaches a later callee at 0x4e509c0. Always choosing the preceding
  body fails there. Every alternative fails across all 796 I/O placements tested as controls.
* Reconstruct the seven jump offsets from the compiler table's PC32
  relocations. Search every aligned word in .rodata using all seven cases
  and the function address. Require one table before comparing the LEA.
  Every field shifted by eight and all 840 one-bit body controls fail.

## Dispatcher calls

Remove all 867 original dispatcher extents from the reference search.
Use the same nearest outside direct reference rule for the full set of
15 helper locations. Decode each witness starting from the owning FDE.
All seven earlier candidates now have complete independent placements.
All 910 earlier predictions still agree. The 440 previously rejected
fields now reach 0x30273d0, independently of the recorded destination.
Each shifted prediction and all 18,900 alternative targets fail.

The [updated 252 callers](partial-comparison.json) improve from
494,423 to 496,180 equal bytes across 507,687 bytes. All 3,255 remaining
fields in these callers stay unresolved. Each of the new placements
also fails when corrupted with those residual fields excluded.
No dispatcher is newly complete. Across all 864 partial dispatchers
the remaining difference is 40,041 bytes in 11,328 fields. The original
negative predictions and previous records remain available.

## Offline replay

Use Rust 1.95.0 with the original harness and dependency licenses,
Python 3.14, pyelftools 0.33 and Capstone 5.0.7. No captured program ran.

```sh
set -e
p=research/work-items/RE-002-node115-rmp-cleanup-link
h=research/work-items/RE-002-node115-rmp-serde-any-inner-census/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/rmp-cleanup.XXXXXXXX")
cp -r "$h" "$tmp/h"
patch -s -d "$tmp/h" -p1 < "$p/probe.patch"
t=x86_64-unknown-linux-gnu
for n in 1 2
do
    RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
      --manifest-path "$tmp/h/Cargo.toml" --target "$t" --target-dir "$tmp/target-$n"
    RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
      --manifest-path "$h/Cargo.toml" --target "$t" --target-dir "$tmp/original-$n"
    python3 -B "$p/rebuild.py" "$tmp/target-$n/$t/release/deps" \
      "$tmp/original-$n/$t/release/deps"
done
```

Both [first](replay-1.log) and [second](replay-2.log) build directories
yielded identical code, table and comparison hashes.
