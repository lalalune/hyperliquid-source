# RE-007 #3916 · Connected spot hold reservation for #115

Risk, part-risk-28, Linux x86-64. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on 7f21f18d2f99514a8d8d5c84635931ecb883bada plus the files in this change.
Boat's automatic refresh reported a missing Git object and unrelated histories.
Local origin/main 668936e31c520e6c4940a0b963c5bbdc6ecee29a had identical assigned
sources and shared map. Its progress rows include all seven leads, including
the two helpers and error drop formerly described as missing.

## Change and reproduction

The existing comparison unit panics on the first valid nonzero reservation
for an existing user. Its manifest pins main.rs, Cargo.toml and README.md.
An initial in-place build matched the caller but failed the old manifest test.
Those files are restored. The only source addition is
`src/node115-risk-spot-hold-reserve/connected.rs`, a separately compiled Rust
2024 unit using the original TokenBalance, the actual node115-base L1Map
module (requires 2024 let chains), and the crate's locked vendored indexmap
2.7.1, hashbrown 0.15.2 and equivalent 1.0.3. The original Cargo bin remains
a comparison fixture. No registry, gate or dependency change.

Run from the root with Python 3, Capstone 5.0.7, pyelftools 0.32 and Rust 1.95.0.
Only independently built code runs. The verifier records source hashes, uses
cargo build --offline --locked --release -j2 for dependencies and runs rustc
twice with opt-level 3, overflow checks, one codegen unit and PIE, for the
test executable and ET_REL object. Exact arguments are in verify.py.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-28-proof
python3 "$p/verify.py" > work/r28-replay.log
diff -u "$p/offline.log" work/r28-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 python3 -B -m unittest tests.test_risk_spot_hold_reserve_115
```

## Observations and interpretation

offline.log gives the decoded FDE addresses from .eh_frame_hdr and .eh_frame,
selected Capstone instructions, tests, full newly compared caller hex and ELF
RELA rows. All direct branches in the three decoded extents land on instruction
boundaries. Addresses are ELF VAs. Names, representation and units are inferred.

* At 0x3bf4b10 the length test precedes the zero shortcut. At 0x3bf4bb9
  and 0x3bf4bc1 the same stack entry passes from 0x3ccabb0 to 0x3f16820.
  Only afterwards does the caller add to word +8, test unsigned total at
  +0 and reject wrap. Its sole balance store is at 0x3bf4be1.
* The first helper tests a tree niche and length below 32 at 0x3ccabd9.
  After search 0x45584b0, a hit or length <=63 bypasses conversion
  0x38837a0. On a compact miss, 0x3ccadba..0x3ccaf30 sets +8 to zero,
  saves map/index at +16/+24, key at +32 and tag zero. The second helper
  branches on tag and +8, zeroes 24 value bytes and calls 0x4546040 for
  compact insertion or 0x370b970 for tree insertion. The compact return
  computes a 32-byte stride plus eight. See also RE-008-node115-l1map-entry-layouts
  and RE-001-node115-l1map-dispatch-references for separate helper comparisons.
* Thus a failed positive reservation in token wei can persist a new zero
  balance. The original empty-map test expects its unwrap panic. The connected
  test with the same user, 130 tokens, index 1 and one wei checks false plus
  a retained zero triple. Four more misses exercise 63/64 compact and 31/32
  tree rows and check all neighbors. Other tests cover unknown users, zero,
  out-of-range token, exact fit, excess, u64 wrap and preservation of word +16.
  Three shared map tests also run. No prices or size conversions are involved.

## Comparison limits

The single existing 293-byte reservation FDE retains 270 raw equal bytes,
23 differences inside seven four-byte fields and zero differences elsewhere.
No operands are applied. The log abbreviates compiler symbol hashes. Types
4, 2 and 9 are PLT32, PC32 and GOTPCREL. Target destinations are decoded
and checked as observations, without inferring independent link placement.
Changing the real object entry RELA addend to -3 in memory must fail.

This build emits 5009/985 and 3232/252 bytes for entry and or_default
(build/target). A single-use experiment inlined helpers into an 8109-byte
caller. Initializing a real balance in the driver provides a second use.
With the small error model the caller was 287 bytes. The 112-byte error
storage follows RE-010-node115-error-drop-copies. Disposal is still a stub,
and tag semantics, other payloads, hash/find identity, panic data, unwind
identity and transitive placement remain open here. The lookup context
0x4716cc0 has a separate registered comparison. No new registration candidate,
whole-node behavior or additional byte credit is claimed.
