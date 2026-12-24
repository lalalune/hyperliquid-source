# RE-015 #3909 · Spot/Mark/ExternalPerp serializer placement

Worker part-constants-02, constants interface. Tested base
`9db3ecb8aeb997a60d0e196669550811521923cf`, Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Packet only. Proposed replacement comparison for **risk**
`node115-fp-ser-risk-22e3810`, [0x22e3810,0x22e3a17).
No additional range, registry change or gate. The two other RMP copies
0x3d4d420 and 0x5361090 and visitor 0x22e20d0 already have full comparisons.
Unknown-variant helper 0x17fbba0 remains separate (123/132).

## Question and result

Can the six missing reserve placements be predicted without consulting
this serializer's operands? Yes. The registered object matches 501/519
bytes directly and 495/495 outside relocations. Six PLT32 fields occupy
24 bytes, of which 18 differ. The predicted stream matches 519/519 with
no mask. This resolves 18 raw differences within an existing window.

## Replay from repository root

Use a clean work/const02 Cargo target directory on first replay.
The verifier runs the existing RE-001-node115-first-party-serialize-census
harness build with RUSTFLAGS="-C save-temps", cargo +1.95.0 build -j2
--offline --locked --release --target x86_64-unknown-linux-gnu. The real
manifest pins serde 1.0.229, rmp-serde 1.3.0, serde_json 1.0.140 and
tikv-jemallocator 0.6.0. Input hashes and versions are in offline.log.

```sh
set -e
p=research/work-items/RE-015-node115-part-constants-02-proof
make doctor
cargo +1.95.0 test -j2 --offline --locked --target-dir work/codec02 --manifest-path src/node115-spot-mark-codec/Cargo.toml >work/test02 2>&1
grep '^test .*ok$' work/test02 | sort | diff -u <(sort "$p/tests.log") -
python3 "$p/verify.py" >work/proof02
cmp "$p/offline.log" work/proof02
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and method

* The crate under src/node115-spot-mark-codec uses core and alloc.
  lib.rs models dispatch, keys, durations and storage, entry.rs adds
  insertion. The 15 tests include target serializer and visitor vectors.
  The compiler comparison uses the existing independent derived Serialize
  harness for the same names. No compiler identity is asserted for the
  handwritten crate. The census label Fam55 maps to **SerEnumFam32**
  in records.json. Two JSON candidates have length 311, so the verifier
  selects both source symbols by their registered hash suffixes.
* Reparse .eh_frame and decode complete ranges with Capstone. At the
  independent JSON peer 0x22e3a20, all 279 bytes outside eight ELF
  relocations match. Four reachable E8 sites at 0x22e3ae9, 0x22e3b07,
  0x22e3b28 and 0x22e3b49 have the identical compiled RawVecInner
  symbol as the RMP calls. All four decode to 0x231e050. The rebuilt
  definition matches that 142-byte FDE outside its three relocations
  (130 bytes). The two handle_error GOT fields and finish_grow call
  remain unplaced here. JSON string and formatter fields are excluded
  from the peer shape check. No peer or helper upgrade claimed.
* Infer shared placement from that symbol and disjoint peer. Form the
  predicted stream from compiled spans and signed S + A - P expressions
  at the ELF offsets before reading the measured body for comparison.
  No target instruction or object is modified. offline.log retains the
  original hex, RELA entries, prediction, target, differences and xrefs.
  All 131 RMP instructions are reachable following both conditional
  edges and assuming returning calls. The caller from
  RE-015-spot-mark-callers-115 has a reachable E8 at 0x25d6860 targeting
  the measured entry. No whole caller, unwind-byte, allocator behavior,
  global uniqueness or whole-node equivalence claim.
* A corrupted target sample toggling bit zero at offset 254 fails the
  unmasked comparison. A wrong inferred helper shifted by 16 fails at
  all six fields. Neither control executes captured code.

Initial make verify on 7d2f6c337a stopped on an unrelated packet digest
for src/exchange/src/perp_trade_limits.rs. The first refreshed run hit
the shell timeout during packet checks. On the tested base make doctor
passed and the longer `make verify` retry reproduced the same independent
digest failure after artifact and import verification. No exchange files
were changed. The replay commands above isolate this packet.

Boat advanced the parent to 91fcc29cc492e69603a187bfca572386dc39fd7f.
The codec, census harness and FDE parser inputs were unchanged.
Repeated the isolated replay and Rust tests on this parent.
