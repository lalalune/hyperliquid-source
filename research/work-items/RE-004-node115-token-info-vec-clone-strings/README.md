# RE-004 #3908: second copy of the spot token list clone, 0x5b40650

- Target: node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Window: 0x5b40650..0x5b4104f (2,559 bytes), `<Vec<TokenInfo> as Clone>::clone`, one complete FDE.
- Only caller: 0x55ea176 in 0x55ea030 (40,220 bytes, not rebuilt here).

## Observed

- Same record, field offsets and clone order as 0x3d9f0a0 (RE-004-node115-token-info-vec-clone, 3,165 bytes).
- The copies differ in one decision: 0x3d9f0a0 has the clone of the keyword list (`Vec<String>`) inlined, this one
  calls 0x5b48650.

## Result

- Source: `main.rs` of the first packet with one added line, a second user of `Vec<String>::clone`. With it the
  compiler keeps that clone as a function. Without it the build gives the 3,165-byte copy (control `alone`).
- 2,436 of 2,559 raw bytes equal; 2,399 of 2,399 outside 40 relocation fields. Unwind record, LSDA and type table equal.
- Runtime slots are checked by name, the `Location` (btree/map.rs:306:46) byte for byte, and the compiled bodies of
  the four callees 0x521b4d0, 0x5b48650, 0x5242510 and 0x5b235d0 are equal too.
- Two clean builds give equal objects; 4 codegen units give the same body. One-byte changes, shifted and shortened
  ranges and the control builds are rejected.

## Assumed or not known

- As in the first packet: names come from the serializer, `walk` and the extra set clone are not claims about the
  node, and the word of `seeded_usdc` is typed as a pointer. With `Option<Wei>` this copy is 2,534 bytes (control
  `integer`), so both copies in the node show the same two-word copy. Its reason is still open.

## Replay

    bash research/work-items/RE-004-node115-token-info-vec-clone-strings/build.sh OUTPUT
    python3 -B research/work-items/RE-004-node115-token-info-vec-clone-strings/census.py OUTPUT
