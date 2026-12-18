# RE-001 #3929 · Which ABI word reader does the revert decoder use?

Static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 874166bddc6b19c7259d75b2bbc6fca32aa932d3. One empty S3 entry,
index 120703, allocated to foundation as vendored-crates. This tests
the [revert decoding observation](../RE-005-node115-action-eth-display/README.md)
against a compiled word reader and the error path's actual helper chain.

## Reproduce

From repository root, Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7. Use cached crates or populate from the
two existing locks with the fetch loop. No node, visor or probe execution.

```sh
for name in b256-display secp-global-contexts; do
  cargo +1.95.0 fetch --locked --manifest-path "research/work-items/RE-001-node115-$name/Cargo.toml"
done
p=research/work-items/RE-001-node115-solidity-offset
for d in work/i5word-a work/i5word-b; do
  python3 -B "$p/replay.py" --check "$d" > "$d.log"
  diff -u "$p/offline.log" "$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial runs used --record then --register followed by make catalogue.
The checker compiles alloy-primitives 1.5.2, const-hex 1.14.0 and
tikv-jemallocator 0.6.0 from those locks, then [offset.rs](offset.rs)
with -O, checked overflow, four codegen units, ThinLTO, saved objects
and true as final linker. It includes the existing, unaltered
[alloy-sol-types 1.6.1 utility](../RE-011-node115-evm-identity-batch-6/harness/vendor/alloy-sol-types-1.6.1/src/utils.rs)
under its [MIT license](../RE-011-node115-evm-identity-batch-6/harness/vendor/alloy-sol-types-1.6.1/LICENSE-MIT).
Only the constructed error arm is modeled. The other eleven variants
supply a tag range and storage. Their contents and the complete type
layout remain unknown. The probe uses a cold inline constructor and
an additional variable-length encode call to keep the general helper.

## Observations

ELF VAs below use exclusive ends. The 0x5bd9010..0x5bd9580 caller has
two calls to 0x5bd9750 at 0x5bd918b and 0x5bd930d. Both load the byte
at rsp+0xe0 then compare with 12. The latter also loads rsp+0xe8.
[offline.log](offline.log) preserves both instruction sequences.

The FDE at 0x5bd9750..0x5bd97c7 compares bytes 0..23 against zero
using a 16-byte and an 8-byte load. Only the zero prefix reaches
0x5bd97b6, which loads the last eight bytes, swaps byte order and
sets tag 12. This admits zero through 2^64−1. A one at byte 23 with
zero low bytes represents 2^64 and fails. Failure passes length 32
to 0x5bdba90 with output at +32, stores the borrowed description
`offset (usize)` from 0x94181a at +16 with length 14 at +24,
sets the high-bit sentinel at +8 and returns tag zero. These are
static implications of the instructions. No runtime input was sent.

## Comparisons and limitations

The full 119-byte as_offset symbol matches 113 bytes raw and all
111 bytes outside the PLT32 at +59 and PC32 at +66. Both destinations
are checked. The 372-byte const_hex::encode_inner at 0x5bdba90
matches 336 raw, 328/328 outside 11 fields and all 24 LSDA bytes at
0x3fccd8. Its SSSE3 callee at 0x5bd9eb0 matches 303 raw and 303/303
outside four fields. Both helpers already have windows. Only the word
reader is registered. All masks are compiler relocations of four bytes,
recorded with destinations in [records.json](records.json). The three
unaltered compiler sections in [offset.bin](offset.bin) follow that order.
Two independent builds agree. Flipping the first opcode or any displacement
and truncating each extent by one byte are all rejected.

A separate probe using the 1.6.1 Error directly with the batch-6 dependency
set produced 95 bytes at four units with type_check_fail out of line.
This comparison resolves the reader under a layout hypothesis. It does
not identify the exact original release, establish all error arms, verify
the complete caller, prove CFI equality or close downstream allocator and
CPU detection bodies. No gate change. Next compare the 0x5bd9580
revert-string formatter and trace its tag-2 writer.
