# RE-001 · Lower-half L1Map-shaped drop copies with identical destinations

Foundation / rust-core, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `27de5b5c835e5743cbae8e4420555e57ac821bb9`. Static comparison only.

## Question

Which of the 26 disjoint lower-half candidates in starts.txt can reuse a compiled
representative from [the upper-half packet](../RE-001-node115-upper-l1map-drop-variants/README.md)
with **both** relocation destinations unchanged? The starting list came from matching
the 256 object bodies to the 66,554 unique .text FDE ranges starting below 0x3c04e80.
Of 304 matches with the canonical allocator slot and an FDE tail destination, 278
already intersected registered windows. The verifier audits the fixed remaining cohort.

## Results

Ten previously retired copies now have matching references. Each old comparison
in [the retirement ledger](../RE-001-node115-foundation-fde-twins/rule-h-component-before.json)
masked a different direct jump. The verifier reads the old jump again from the ELF.
The three replacement references below share both the direct jump and the indirect
slot 0x64df4a0 with the respective candidates. The 16 holds lack a matching reference
in this compiler packet and receive no registration.

| Copies | Stride | Old direct destination | New reference VA | Shared direct destination |
|---:|---:|---|---|---|
| 6 | 21 | 0x247a370 | 0x3cf04b0 | 0x3931e80 |
| 1 | 32 | 0x2474d20 | 0x3ced890 | 0x3937960 |
| 3 | 32 | 0x2474d20 | 0x3cf03e0 | 0x392cc20 |

See offline.log for every half-open VA range, source offset, raw count and decision.
The ten windows add 414 compared bytes, 342 raw equal, 72 relocation-only and zero
unmatched. None is wholly raw equal. Only the compiler's PLT32 operand at +16 and
GOTPCREL operand at +38 (stride 21) or +34 (stride 32) are masked, four bytes each,
addend -4. The source is the upstream packet's MIT harness, rustc 1.95.0 ThinLTO,
16 codegen units, unchanged bodies.bin. No target operands were written to the source.

## Replay

From the checkout root on macOS arm64, Python 3.14.5, Capstone 5.0.7, with LFS inputs:

    make fde-index
    d=research/work-items/RE-001-node115-lower-l1map-strict
    python3 "$d/verify.py" >work/lower-check.log
    cmp work/lower-check.log "$d/offline.log"
    (cd "$d" && shasum -a 256 -c MANIFEST.sha256)
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The verifier uses VA minus 0x1000 for .text file offsets. It checks complete FDE
decoding, a unique compiler match, both operand positions and destinations, the
BTree-labelled tail entry, and registry exclusion. A one-bit change outside both
fields must break comparison. Mutating either masked displacement must change the
resolved address pair. The optional --emit writes records.json and the shard only.

The branch structure fits a capacity-niche enum with drop-free rows. The exact
container, K/V types, runtime GOT binding, caller ownership and callee semantics
remain open. A next check for held rows is to reconstruct their caller layouts
independently. All credit is dependency-only. No acceptance gate changes.
