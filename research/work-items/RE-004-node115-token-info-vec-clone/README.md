# RE-004 #3908: clone of the spot token list, 0x3d9f0a0

- Target: node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Window: 0x3d9f0a0..0x3d9fcfd (3,165 bytes), `<Vec<TokenInfo> as Clone>::clone`, one complete FDE.
- Only caller: 0x3bf6a45 in 0x3bf6950 (10,761 bytes, not rebuilt here).

## Observed

- Element size 0x158. Offsets read from the node, asserted in `main.rs` and produced by the compiler without layout
  attributes: seeded amount 0 (tag and word), frozen users 0x10, spec 0x30, spots 0x50, full name 0x68, annotation
  0x80, deploy gas 0xf0 and 0xf8, non-circulating users 0x100, fee share 0x118, deploy time 0x120, EVM contract 0x12c,
  deployer 0x142. Annotation: category 0, description 0x18, keywords 0x30, display name 0x48, time 0x60.
- Clone order: spec name, spots, full name, seeded word, the two sets, category, description, display name, keywords.
  This order is the field order in `main.rs`, which is also the order the record's serializer writes
  (RE-004-node115-token-info-shared-fields, 0x3c44290).

## Result

- 2,986 of 3,165 raw bytes equal; 2,985 of 2,985 outside 45 relocation fields. Unwind record, LSDA and type table equal.
- Relocations are followed: runtime slots by name, the `Location` constant (btree/map.rs:306:46) byte for byte, and
  the four callees 0x391c6a0, 0x3d92cc0, 0x3935f50 and 0x3d92f80, whose compiled bodies are equal too.
- Two clean builds give equal objects. 16 and 4 codegen units give the same body.
- Rejected: every one-byte change outside the fields, shifted and shortened ranges, and two control builds.

## Assumed or not known

- The names of types and fields come from the serializer packet, not from this function.
- The word of `seeded_usdc` is typed here as a pointer. The serializer shows an integer amount. With `Option<Wei>` the
  only difference is that LLVM copies tag and word as one vector instead of two words (3,142 bytes, control `integer`),
  and #115 has the two words. The reason in the original program is not known; the layout and the copy are the same.
- `frozen_users` is an `Option` here. The function only shows that tag 1 carries a set.
- `walk` and the extra set clone in `main` stand for other users of the set; they are not claims about the node.
- ThinLTO includes the sysroot crates here, which inlines `String::clone` as in the node. Without them the body is 2,604 bytes.

## Replay

    bash research/work-items/RE-004-node115-token-info-vec-clone/build.sh OUTPUT
    python3 -B research/work-items/RE-004-node115-token-info-vec-clone/census.py OUTPUT
