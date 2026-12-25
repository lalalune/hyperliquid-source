# RE-004 #3908 · node #115 token_to_genesis value call

Worker new23-child-assets-065 on Linux x86-64, base
`7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Candidate for coordinator review is a binding on foundation window
`node115-l1seq-412eff0`, PLT32 +1292 to assets
`node115-assets-tokgen-3bfdb40`. No new window or gate credit.
Only this README, verify.py, offline.log and their manifest change.

## Observations

* The child manifest builds recon with token_genesis_ser and tikv-jemallocator.
  Post-ThinLTO recon objects link main through exercise_all and tokgen::exercise
  to the owned Vec TokenGenesis serializer. The log gives instruction hex for
  those edges, full serializer hex and ELF RELA offsets, types and addends
  (9 GOTPCREL, 4 PLT32, 2 PC32). The Rust names come from the build.
* The seed catalogue is empty. The verifier checks indexed starts and lengths
  against PC-relative .eh_frame FDEs, then walks direct branch and fallthrough
  edges from entry, treating calls as returning. Indirect jumps stop traversal.
  At 0x3c139da r15 is dereferenced. In that writer's FDE
  [0x3c13960,0x3c154c1), the +0xb flag guards the 16-byte
  token_to_genesis key at 0x454320. Both key omission and successful emission
  reach +0x570 on that base. The iterator constructed at rsp+8 goes to
  0x412eff0 at 0x3c14188. This differs from the plural token_to_genesises
  path in RE-009-node115-abci-high-state-maps.
* The tag-2 construction calls 0x4561e80, scaling three endpoints by 3 times
  32. The consumer advances 96 bytes and sets r12 to row+8. The other arm
  takes rbx/r12 from rax/rdx after the registered BTree iterator at 0x37c9e40.
  On the buffered path the 0x92 pair marker precedes the rbx key argument
  to 0x41cfc10. After its success check, r12 reaches rsi at 0x412f4f5
  without intervening writes. The value call is at 0x412f4fb.
  The inferred layout is an eight-byte key slot and an 88-byte value region,
  consistent with RE-001-node115-foundation-json-token-genesis-rows.
  This does not establish the logical key width or exclude padding.

## Prediction and uncertainty

RE-004-i3908-assets-token-genesis-ser compared the serializer itself.
Here the caller displacement is excluded from selection. Of 17 equal-length
.text FDEs two agree on all 1039 bytes outside the child's eleven four-byte
relocations and on existing_token_balances. The 0x2759150 variant fails four
literal bytes. The seven reserve calls at 0x4d77e00 select 0x5963a10.
Only 0x3bfdb40 shares all seven with the caller's independent buffer growth
edge at 0x412f6f1 to 0x43bd910. Shared reserve placement is a selection
hypothesis tested by the held-out edge, not a universal linker rule.

The registered RE-002-i3929-l1map-rmp-sequences placed.bin slice retains
five unresolved fields. The selected entry minus next IP predicts 40e6acff,
equal to all four held-out bytes. Raw equality stays 2102/2120. Of 18
differences, 14 remain unexplained here across four fields. No operands
are written. The two child BTreeSet sequence bodies measure 1215 bytes
against 692 at 0x4152580. No helper equivalence, alternate writer path,
unwind semantics, runtime behavior or production attribution of recon is
claimed. The CFG checks cover selected reachable instructions, not all paths.

## Offline reproduction from repository root

    make doctor
    make verify
    p=research/work-items/RE-004-node115-new23-child-assets-065-proof
    python3 "$p/verify.py" >work/065again && cmp "$p/offline.log" work/065again
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    git diff --cached --check

Doctor exited 0. Verify authenticated the target then exited 2 at
`verify_packets: Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs`.
An earlier checkout ad6844e07f stopped at src/evm-rpc/src/handlers.rs.
Both are outside this packet. The isolated replay builds with cargo +1.95.0
--locked --offline -j2 under work/065build and rejects a changed field key,
a flipped value offset and a flipped displacement before reporting PASS.
It requires the existing work/index/node-115-fde.tsv, pyelftools and Capstone.
No captured or rebuilt executable runs.
