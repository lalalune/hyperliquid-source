# RE-002 #3929 · serde_json Result cleanup in node #115

Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f7af0efa5b74dcab057d07570eaa72276c5af13e`. All addresses below are ELF virtual addresses unless specified.

Can two disjoint callers predict which copy of the JSON ErrorCode destructor
these Rust core callers use? The [earlier result](../RE-002-node115-json-result-thinlto-link/)
already found both complete matches by whole-body trials. This packet replaces
that selection step for these two cases with independent peer agreement.
The current [external slots](../RE-002-node115-thinlto-external-slots-link/)
rows still differ at offsets 28–30 inside each PLT32 field at +28.

| Existing rust-core ID suffix | Representative Result success type | Fresh raw | Registered | Peer prediction |
|---|---|---:|---:|---:|
| w2-thinlto-1d985a0 | Vec of String | 161/180 | 177/180 | 180/180 |
| w3-thinlto-rust-core-1d9dd90 | Vec of (String, u64) | 160/179 | 176/179 | 179/179 |

Coordinator candidates for replacement under the same IDs with prefix
`node115-`. No new intervals, first-party credit, shared edits or gate changes.
The linked hex and hashes appear in [offline.log](offline.log).

## Observations

* [verify.py](verify.py) checks the five vendor suffixes directly in the
  authenticated ELF against [inventory](../RE-002-node115-vendor-inventory/inventory.json)
  and the [build fact](../RE-002-build-provenance/provenance-115.json)
  (file offset 0x4365fd, five occurrences, no version). The
  [release study](../RE-002-node115-serde-json-release-sites/) found
  1.0.149–152 compatible with all 59 source positions and 1.0.154 with
  only 46. Reproducing this glue with 1.0.154 does not resolve that discrepancy.
* [probe.rs](probe.rs) retains Rust-generated destructors for Result with
  serde_json::Error and several vector layouts. Cargo.toml and Cargo.lock
  describe this experiment only. Cargo resolved registry serde_json 1.0.154
  (checksum e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6),
  serde_core 1.0.230 and tikv-jemallocator 0.6.0. No local serde_json patch.
  ThinLTO, one codegen unit, opt-level 3 and overflow checks are probe settings.
* Before scoring, validate the complete [outside callers](../RE-002-node115-json-error-layouts-link/)
  at 0x1d97d60 and 0x1d9ef90 including their FDEs. Invert the peer compiler
  RELA records on their saved linked output. Both independently select
  0x1daeb80, allocator GOT 0x64df4a0 and unwind PLT 0x63f0a50.
  The GOT R_X86_64_RELATIVE addend identifies the registered 165-byte
  sdallocx at 0x635de30. Check the separate [242-byte destructor](../RE-002-node115-wave20-alloc-panic-link/)
  against its complete linked bytes. The earlier trial results serve only
  as a comparison after placement.
* Resolve the fresh object's two PLT32 and three GOTPCREL fields per caller
  with signed little-endian S + A − P, using slot VA for GOT and A = −4.
  No masks or measured operands. Check contiguous decode, local branches,
  both direct calls, actual zPLR FDE extents and both complete 16-byte
  LSDA sections. The protected range +24..+32 covers the destructor call.
  Its cleanup entry at end minus 27 frees the 40-byte allocation and resumes
  unwinding. No dynamic execution or exhaustive indirect control-flow claim.
* The success loops advance by 24 and 32 bytes. Equal-length compiler controls
  with (String, [u64; 3]) and (String, [u64; 5]) change only offsets 83
  and 118 after placement. The strides double and allocation-size shifts
  increase by one. Corrupting the first relocation placeholder in each
  compiler input is rejected before arithmetic.

## Limits and negative results

The fresh ErrorCode section is **206 bytes** with an extra Box drop PLT32
at +178. The outside 242-byte witness has four allocator references
instead of three. The peer placement tests the caller boundary only.
This leaves the helper codegen difference, original types, package graph,
possible private edits and whole ELF unresolved. Next compare the two
helper unwind paths under the same dependency pins. The initial sv1
offline build lacked axum. An exploratory allocator fixture without a JSON
parse emitted 137/136-byte string callers. The final build uses the actual
allocator crate and retains a parse. Only the final experiment is replayed.

## Offline reproduction

From the repository root with cached locked crates and the #115 FDE index.
The verifier builds the probe using rustc 1.95.0 for x86_64-unknown-linux-gnu
with RUSTFLAGS='-C save-temps', cargo build --offline --locked --release -j2
and output under work/sjreal. No binary is executed.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-serde-json-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" >work/sj-replay.log
cmp "$p/offline.log" work/sj-replay.log
```

On the base above, make doctor and make reproduce passed. make verify
passed import verification then failed in the unrelated RE-001-node115-lu-bintableinit-caller-6sites
manifest. The committed tools/node115_lu_bintableinit_caller_6sites.py
hash starts b2a27354 and its committed manifest expects bfb3bc89.
The isolated manifest and replay commands above passed.
