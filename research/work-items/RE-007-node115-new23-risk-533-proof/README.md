# RE-007 #3916 · Deficit row reserve cleanup and placement on #115

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and catalogue revision 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db.
All addresses are ELF VAs. This packet adds verify.py, its offline.log,
this report and a manifest only. It tests the existing implementation without
changing Rust, registries or gates.

## Question and result

Do the two reserve calls in the risk-owned Rayon specialization
`node115-risk-deficit-rows-par-extend-3d9bdf0` have the same failure path?
The [previous comparison](../RE-007-node115-risk-deficit-rows/README.md)
reported 803/862 raw bytes and masked 16 relocation fields. All eight
assignment leads are already registered. The selector at 0x4479a20 calls
the foundation collector at 0x4479be8. That collector calls this FDE at
0x3c6df9e. Its 0x3d9bdf0..0x3d9c14e body is the subject here.

### Observations

* The post-ThinLTO Rust object again agrees on 803 bytes raw, including
  798/798 outside relocations. All 59 differences are explained by 16/16
  independent placement equations covering 64 bytes. The verifier checks
  signed S + A - P for each PC32 (2), PLT32 (4) and GOTPCREL (9), using
  slot addresses for indirect calls. No bytes are patched. See offline.log
  for object hex, offsets, symbols abbreviated by role, addends, destinations,
  predicted and observed fields, and target disassembly.
* Direct placements use separately registered helper FDEs with catalogue body
  hashes rechecked. The symbol-to-window associations are explicit hypotheses,
  not a new identification of each helper. GOT slots are reverse-selected by
  unique RELATIVE referent or memcpy GLOB_DAT. The PLT jump is selected by
  _Unwind_Resume JUMP_SLOT. A disjoint FDE at 0x3d9e820 supplies the Location
  through its LEA at 0x3d9e979 and the adjacent overflow call confirms the slot.
  The target RELATIVE at 0x647a740 names 0x43dae7. Rust's R_X86_64_64
  string reference agrees on library/core/src/iter/traits/accum.rs and 204:1.
  The build path lengths differ (119 versus 85 here). No full data match.
* FDE 0x12685b0 and the compiler FDE selected by its two PC32 links agree
  on the 135-byte CFI tail including padding. Length, extent and augmentation
  size agree. CIE distances, function and LSDA pointers are placement-specific
  and excluded from raw FDE equality. The entire emitted 60-byte exception
  table including padding matches at 0x30a774. Its eight call-site entries
  distinguish the reserve calls even though both select 0x43bd910.
* The unsigned branch at 0x3d9bee5 leads to 0x3d9c0ff. Its exceptional
  edge and that of the checked addition overflow call at 0x3d9becf share
  0x3d9c133, dropping only the list at rsp+0x50. The later branch at
  0x3d9bfb0 leads to 0x3d9c028, whose edge to 0x3d9c109 drops a vector
  at rsp+0x20 then the list at rsp. Both paths resume at 0x3d9c140.
  An initial expectation that all three drops share action 1 failed.
  Only the two list drop calls map to 0x3d9c148 (panic_in_cleanup).
  The vector drop at 0x3d9c124 falls in a gap, with no table entry.

### Interpretation and limits

In rows/lib.rs, deficits_all filters empty results from the parallel IndexMap
scan. L1Map::from_par_iter collects a Vec before sorting, deduplicating and
packing. main.rs anchors this specialization without running the pipeline.
The locked state path, indexmap 2.7.1, Rayon 1.10.0, rayon-core 1.12.1 and
tikv-jemallocator 0.6.0 are unchanged. Rayon's iter/extend.rs unknown-length
branch reserves the sum before consuming the list, then appends each chunk.
This explains the distinct ownership at the two cleanup pads. The second
reserve is an emitted capacity guard. Its reachability with valid exact
lengths is unproved. No captured execution, allocator failure simulation,
whole-link identity, CIE/personality equivalence or margin math claim.
Coordinator candidate is a placement and unwind upgrade only, zero new text
bytes. A separate follow-up could compare the destructor's own unwind rules.

## Replay from repository root

```sh
P=research/work-items/RE-007-node115-new23-risk-533-proof
make doctor
make verify
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=$PWD/work/533build cargo +1.95.0 test --offline --locked --manifest-path src/node115-risk-deficit-rows/Cargo.toml -p rows
python3 -B "$P/verify.py" >work/533replay.log
cmp "$P/offline.log" work/533replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Use a fresh work/533build for the first replay. The verifier runs cargo
+1.95.0 build -q --release --offline --locked --manifest-path
src/node115-risk-deficit-rows/Cargo.toml --bin recon with two jobs and
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0". It uses the checked-in
ThinLTO profile (13/8/256 codegen units for binary/rows/dependencies).
Only stdout is compared. Tool versions are in the log. Different toolchain
roots can change the recorded source path length. Four corrupt copies must
fail, covering a data displacement, carry condition, destructor displacement
and LSDA landing pad. The captured file is read only.

Doctor passed. Five rows tests passed (layout, empty, duplicate, threshold,
large sort). Repository verification passed artifact and import checks then
failed verify_packets on ../../../src/exchange/src/perp_trade_limits.rs.
Earlier main snapshots reported unrelated digest mismatches in frame-stream
(989d665b6b) and evm-rpc (ad6844e07f). No affected files were changed here.
