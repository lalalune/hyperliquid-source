# RE-002 #3929 · MessagePack tuple readers with a nonzero second member

Foundation allocation, vendored-crates dependency. Static Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6d85e15041. Why did both largest unmatched [Wave 3](../RE-002-i3929-harness-same-extent-wave3/)
readers differ only in a short error copy?

## Measurements

The table gives linked ELF virtual addresses with exclusive ends. Each row
covers one complete .text FDE and a complete post-ThinLTO STT_FUNC. Both
builds of each variant gave identical extracted results. The u32 control
changes only the type argument to the derived Unvalidated wrapper.

| VA range | Function | u32 raw | NonZeroU32 raw | Equal outside relocations |
| --- | --- | ---: | ---: | ---: |
| 0x18f56d0..0x18f600d | any_inner | 2186/2365 | 2213/2365 | 2205/2205 |
| 0x3183510..0x3183e4d | any_inner | 2184/2365 | 2211/2365 | 2205/2205 |
| 0x1816470..0x1816639 | TupleVisitor::visit_seq | 382/457 | 407/457 | 405/405 |
| 0x2f9de60..0x2f9e029 | TupleVisitor::visit_seq | 380/457 | 405/457 | 405/405 |

The two compiler bodies total 2,822 bytes. During review,
[batch 05](../RE-002-node115-harness-rematch-05/) registered all four
addresses. This packet independently checks the four source hashes,
tests the u32 alternative and follows the nonzero formatter through
the wrapper. It contributes no additional windows or gate credit.

At +1605 the plain reader loads 16 bytes from rsp+0x6c. The target loads
four bytes from rsp+0x64, then 16 from rsp+0x68 and eight from rsp+0x78.
The conditional jump at +1309 reaches this error path after decoding the
second member. The u32 probe fails on 27 fixed bytes in +1605..+1632,
just as Wave 3 did. Its tuple visitor fails at +336..+360 inclusive.
A one-byte shift and one-bit corruption independently fail for all four
positive comparisons. Only 40 and 13 compiler-provided four-byte PC32,
PLT32 or GOTPCREL fields respectively are excluded. No placement. The
candidate file contains the two unmodified object sections in that order.

## Independent observations

The 630-byte callers at 0x27d5c00 and 0x37b2db0 each call their reader
at +171. A previous [caller model](../RE-008-alt-global-votes/) used a
layout-compatible KeywordHint. The following callee evidence constrains
the type more closely. Operand offsets are decimal from the function start.

* Reader +411 reaches a matching 1,860-byte nested reader at 0x1b8ddb0
  or 0x3220210. At +1192 it reaches the corresponding 457-byte visitor.
  Both use an Expected vtable whose +24 formatter references
  `a tuple of size 2`. All 225 and 18 entries of the two dispatch tables
  at 0x4c80a0 and 0x6beb0c (second table at base +900) agree with the
  compiler's local destinations for each reader.
* Reader +1298 reaches 0x25d55b0 or 0x469aee0. Each 17-byte wrapper
  references the 11 bytes `Unvalidated` at 0x5f174d or 0x7db279, then
  jumps to 0x17c1880 or 0x2f61fe0. Operand +679 there calls 0x17f9370
  or 0x2f7dc40. Following the +206 Expected table and its formatter
  independently confirms `a nonzero u32` at 0x9451ad, as in the earlier
  [extension reader comparison](../RE-002-node115-rmp-action-result-readers/).
* The compiler error record and its `failed to fill whole buffer` bytes
  agree. Source locations have matching filename suffixes, line numbers
  and columns, with different vendor and registry paths. The 76-byte
  and 32-byte exception tables match exactly. CFI instructions match
  after excluding record headers, LSDA pointers and trailing zero padding.
  CIE identity, personality resolution and complete unwind linkage stay open.

## Interpretation and limits

A tuple of String and Unvalidated<NonZeroU32> is sufficient in this
compilation context. Rust layout and optimization affect error transfers
even when both successful payloads occupy four bytes. These data do not
identify the private enclosing type or establish a unique crate graph.
The probe's deeper deserialize_newtype_struct is 747 bytes versus 759
in the target. The target's nonzero extension path is independently
grounded above. In the second reader, four cleanup references reach
two different bodies. At 0x30273d0 +25 and 0x3000e90 +31 the target adds
an offset to rdi where the probe loads a pointer through rdi. Their
tail jumps both reach 0x3025e80. No helper credit for these comparisons.
The remaining immediate helper comparisons agree outside relocations.
External runtime, allocator and unwind references are recorded without
rebuilding them. See records.json for raw offsets, masks, helper hashes,
addresses and the two negative build results. Next test the 759-byte
wrapper under the direct action decoder's inlining context.

## Replay

Run at the repository root in a clean work directory with the locked
crates cached. No node or probe execution. prepare.py reuses the
[existing harness](../RE-002-node115-rmp-serde-any-inner-census/harness/)
at the base revision, retaining its dependencies, allocator and release
profile (opt-level 3, ThinLTO and overflow checks). The probe adds one
tuple invocation. Locked serde and serde_core 1.0.229, serde derive,
rmp-serde 1.3.0 and rmp 0.8.14. Tool versions and hashes are in offline.log.

```sh
p=research/work-items/RE-002-rmp-nonzero-tuple
python3 "$p/prepare.py"
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for mode in nz plain; do
  for build in a b; do
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
      --target-dir work/tuple-$mode-$build --manifest-path work/tuple-$mode/Cargo.toml
  done
done
rustc +1.95.0 -Vv
python3 -c 'import elftools,sys;print(sys.version.split()[0], elftools.__version__)'
sha256sum work/tuple-{nz,plain}/lib_rmp/src/lib.rs work/tuple-nz/Cargo.lock
python3 "$p/check.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial generation used check.py --write. The registry check is read-only. Check with make verify catalogue-check, python3 tools/byte_window_overlaps.py
and python3 -m unittest tests.test_audit_i3929_harness_same_extent_wave3_115.
