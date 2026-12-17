# RE-002 · IndexMap hash calls and duplicate SipHash helpers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Five complete FDEs from the [layout probe](../RE-002-node115-indexmap-raw-groups-link/probe.rs)
match all 1,823 bytes after resolving their calls. Initial agreement was
1,803 bytes. Three original intervals remain under their existing IDs.
Two new nonoverlapping intervals add 726 bytes. All addresses are original
ELF virtual addresses.

| Start | Length | Input | Call target |
| --- | ---: | --- | --- |
| 0x2b6e540 | 363 | Wave 20 unattributed A | 0x2b41610 |
| 0x47172c0 | 371 | Wave 3 | 0x45927a0 |
| 0x4717440 | 363 | 20-byte key | 0x45927a0 |
| 0x47175b0 | 363 | 16-byte key | 0x45927a0 |
| 0x4ef4560 | 363 | Wave 4 | 0x4ecead0 |

## Evidence

The [report](linked-comparison.json) includes 156 disjoint call sites,
source and target digests, placement choices and all failed alternatives.
The [remaining fields](partial-comparison.json) are empty. Each compiler
section has one PLT32 call. The initial search uses the compiler field
only for locating candidates. No bytes are masked in the final comparison.

* The two complete DefaultHasher writes and sixteen core SipHash writes
  in the [runtime](../RE-002-node115-rust-tls-runtime-census/) and
  [Wave 13](../RE-002-node115-wave13-monomorph-census/) records have the
  same extent of 471 bytes. The two code shapes differ at +35, the
  register in a comparison with four. Each candidate is checked against
  all 471 bytes of its own compiler archive and the ELF. The probe alone
  reproduces the DefaultHasher variant. The two calls in the outer groups
  instead go to the independently rebuilt core variant. None of those 18
  callees are counted here.
* Exclude all five callers and decode every other direct call to the 18
  candidates from its own FDE start. The nearest three distinct outside
  callers agree in each case. The next following user disagrees and
  is recorded too. This tests a locality hypothesis, and the measured
  calls cannot contribute to the prediction.
* The three adjacent bodies at 0x47172c0 use the same helper. The two
  363-byte source bodies differ at +109, the immediate key width.
  A separate 370-byte source shape has no compatible complete FDE and
  stays excluded. All 85 other call assignments and all five shifts by
  eight fail. Flipping one bit in each byte separately fails all 1,823
  comparisons.

The source represents compatible monomorphizations. The compiler's
exact cross-crate inlining decisions, original key types and full dependency
identity remain open. The next step is to distinguish the outside
entry wrappers that share this family.

## Offline replay

Use the [raw table replay](../RE-002-node115-indexmap-raw-groups-link/README.md#offline-replay)
with Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7.
Keep its build directory and shell variables. Run twice with independent
build directories. Neither captured nor probe binaries are executed.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-hash-calls-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
wave=research/work-items/RE-001-node115-wave20-unattributed-a-census
python3 -B "$packet/rebuild.py" "$tmp/map-registry.json" "$vd" "$tmp/harness" "$archives" "$deps" "$tmp/probe" "$wave"
```

The [offline log](offline.log) contains both results.
