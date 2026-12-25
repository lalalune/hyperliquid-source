# RE-007 #3916 · risk · part-risk-35 · Linux x86-64 #115

Tested base `f7af0efa5b74dcab057d07570eaa72276c5af13e`.
Static input `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Candidate for coordinator review is the existing row
`node115-risk-book-status-3c0f670`, [0x3c0f670,0x3c0f83e).
The prediction line in offline.log contains the full placed hex after SHA-256
`c021b52bc4a12b91e6ed29cc22c94c3a7d2988982e9138d0961e207a44ff40e0`.
The original object matches 426/462 bytes. The registered wave1 placed.bin
slice at 14837 matches 438 after three GOT fields. Resolving the remaining
four direct calls and three Location references gives **462/462** (+24)
with no caller mask. No new coverage interval, registry change or gate credit.

## Evidence and interpretation

* verify.py validates the indexed records against .eh_frame (zR, signed
  PC-relative start and span, empty FDE augmentation), including status
  at 0xe50e14 and counter at 0xe5050c. Both decode completely and every
  jump lands on an internal instruction boundary. This checks local CFG
  targets only. It does not recover unwind rules or prove reachability.
* Disjoint peer RE-007-node115-risk-book-counter at 0x3c06980 has two
  direct call pairs. The repeated first destination 0x47172c0 has the
  registered foundation hash body digest (node115-w3-thinlto-vendored-crates-47172c0).
  Its second destinations uniquely distinguish the two compiled get_index_of
  bodies. Each matches 212/212 bytes outside eight ELF fields (32 bytes)
  against one peer destination and differs at 20 positions against the other.
  The ID then row interpretation follows the two map accesses in main.rs.
* The last two peer indirect calls share a GOT entry pointing to the
  registered node115-std-1680cbf body. Peer LEAs and RELATIVE file pointers
  identify spot_meta.rs 590:25 and IndexMap map.rs 762:26. The former is
  assigned by the shared slot-index operation (local main.rs 66:26), the
  latter by library file suffix and coordinates. This infers source roles.
  The local and target Location objects themselves differ. Component ownership
  remains open given the spot metadata anchor.
* For every compiler RELA, emit the signed little-endian value S+A-P with
  S the peer-selected callee, Location or GOT slot. Stream these expressions
  between unchanged object spans before comparing to status. No target status
  operand supplies an expression. The older status packet already disclosed
  destinations, so this is an independently replayable placement check, not
  a blind discovery. Wave1 bytes enter only for the baseline count.
* The local hash helper is 355 B versus 371 B in #115. Its identity remains
  unproved, as do lookup relocations, full data layout and whole-node linking.
  Only the caller has complete predicted identity. The registry and seed
  review found the existing status row and no exact hex seed for this start.

## Changes and replay

The sole implementation unit src/node115-risk-book-status/src/main.rs is
unchanged. status uses BTreeSet, ids.get and row_of. id_of is unused and
other_* and raw_* retain helper codegen. Cargo.lock pins vendored indexmap
2.10.0, hashbrown 0.15.4 and equivalent 1.0.2. Added one integration test in
tests/target_vectors.rs for unsigned extremes across a multi-node tree
(seta/sbb at 0x3c0f6ca), held-slot priority, and translated row keys including
a held ID. Names and return meanings follow the existing model. Only rebuilt
Rust executes. The verifier rejects a substituted peer Location and a truncated
target body. offline.log includes actual RELA fields, helper hex and xrefs.
tests.log records all four release tests.

Run from the repository root with the indexed target, pyelftools, Capstone
5.0.7 and Linux AMD64 Rust 1.95.0. Two clean builds produced identical logs
on Boat. Compiler symbol hashes may vary with checkout paths.

```sh
p=research/work-items/RE-007-node115-part-risk-35-proof
make doctor
make verify
python3 -O "$p/verify.py" >work/r35-replay
cmp "$p/offline.log" work/r35-replay
cargo +1.95.0 test -j2 --manifest-path src/node115-risk-book-status/Cargo.toml --offline --locked --release --target-dir work/r35 -q -- --test-threads=1 --format=pretty
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
