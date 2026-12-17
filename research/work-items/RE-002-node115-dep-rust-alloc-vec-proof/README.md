# RE-002 #3929 · Vec assertion calls in node #115

Foundation dependency rust-alloc, Linux x86-64 ELF virtual addresses.
Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `b7afab26968638c5f50e58fd5f8796fe725a398a`.

Can a separate reference to the same formatter predict the ambiguous GOT slot
for Vec without trying placements against the four measured bodies?

## Observations

[Offline replay](offline.log) compares four contiguous .text FDEs ending at
0x141e398. Full input sections match the hashes and relocation records in
[std-census](../RE-002-node115-std-census/census.json) and
[rust-sysroot-identity](../RE-002-node115-rust-sysroot-identity/identity.json).
The earlier identity analysis already checked destination consistency. The
[finite trial](../RE-002-node115-sysroot-call-link/finite-comparison.json)
already found a matching swap_remove placement among two choices.

| Vec assert_failed | Start | Object equal | Placed equal | Sample incoming call |
|---|---|---:|---:|---|
| insert_mut | 0x141e29d | 49/61 | 61/61 | 0x5bd5645 |
| swap_remove | 0x141e2da | 52/68 | 68/68 | 0x1635401 |
| remove | 0x141e31e | 49/61 | 61/61 | 0x160e781 |
| split_off | 0x141e35b | 49/61 | 61/61 | 0x5d05197 |

* Rust 1.95.0 (59807616e1fa2540724bfbac14d7976d7e4a3860) agrees with
  [.comment and build provenance](../RE-002-build-provenance/provenance-115.json).
  The replay uses the published x86_64-unknown-linux-gnu rlibs directly.
  Archive hashes and member names are in the log. Rust code bytes retain
  [copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
  [MIT terms](../RE-002-node115-std-census/rust-LICENSE-MIT).
* In libcore the usize and u64 Display symbols share section 905, offset 0,
  size 266. Two RELATIVE slots point at the same
  [linked formatter](../RE-002-node115-sysroot-shared-bindings-link/) at
  0x1689420. The separate liballoc NulError Display FDE at 0x141ed40
  uses the usize symbol at object offset 0x13. Its target displacement
  selects 0x64df6c8. Applying that choice throughout Vec predicts all four
  fields. Substituting 0x64e0a98 in each computed body fails exact comparison
  at two bytes apiece, despite identical function destinations.
* [panic_fmt](../RE-002-node115-sysroot-call-link/) at 0x1680e80 has one
  GOT slot, 0x64df6b8. Both linked core anchors are checked byte for byte.
  Four entire format objects uniquely locate their .rodata addresses.
  swap_remove also loads RDX from a fixed Location at 0x63f3d38, identified
  by the object's nested path relocation and full length/line/column tuple
  for library/alloc/src/vec/mod.rs line 2202 column 13.
* For all eight GOTPCREL (9) and five PC32 (2) fields the verifier writes
  signed LE32 of slot or data VA minus four minus field VA. Zero masks.
  Capstone checks one block ending in an indirect call and every RIP operand.
  The FDE index is cross-checked against .eh_frame CIE encodings and ranges.
* The log records bounds branches into four call blocks and follows their
  GOT slots. Three pass caller Locations in RDX. The insert_mut branch at
  0x5bd5548 tests unsigned r13 below r12 and passes r12 and r13 as index
  and length. Its Location names z_forks/reth-ethereum-forks/src/hardforks/mod.rs
  line 150 column 20. split_off names url/src/parser.rs line 1304 column 43.
  Both paths agree with the [inventory](../RE-002-node115-vendor-inventory/).
  remove names std sync/mpmc/waker.rs line 92 column 43.

## Inference and limits

These results support stock sysroot assertion handling even at the private
fork call site. Sharing the same symbol binding across this object is a
placement hypothesis tested here. The witness is outside the four functions
and receives no credit. This is a post hoc replay using known addresses.
The four existing windows are replacement candidates for the coordinator
(199 to 251 equal bytes after placement, no additional extent). No registry
or gate changes. Original flags, fork revision, caller equivalence, normal
Vec mutation paths and whole-library identity remain open. Next trace the
fork's successful insertion path separately from its cold assertion edge.

## Offline reproduction

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU ar 2.42.
Run from the checkout with the existing #115 FDE index and Rust 1.95.0.
No captured code runs.

```sh
set -e
p=research/work-items/RE-002-node115-dep-rust-alloc-vec-proof
mkdir -p work/vec
python3 -B "$p/verify.py" > work/vec/replay.log
cmp "$p/offline.log" work/vec/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
