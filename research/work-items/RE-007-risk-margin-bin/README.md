# RE-007 #3916 · MarginTableSerde on MessagePack binary input

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 5f7d912e51. Does the sequence entry reached from 0x4b79c70
read normal margin tiers or reject a sequence of individual bytes?

## Evidence

ELF VAs, exclusive ends. Direct call e86b92caff at 0x4b7a9f0 in
[0x4b79c70,0x4b7b70d) targets [0x4823c60,0x4823fac). The latter has
an 844-byte .eh_frame extent at FDE 0x12cd788. The first 44 bytes
occur once in this ELF. This test excludes another copy with that
prefix only. The lead came from RE-007-node115-risk-function-inventory.

* At 0x4823c74 the cursor at +0 is tested for null, then compared to
  the end at +8. Missing element zero calls 0x47d2d20 with the
  39-byte expectation at 0x910a10, "struct MarginTableSerde with 3
  elements". The first returned word becomes 0x8000000000000000.
* 0x4823ccb reads one unsigned byte. 0x4823cd5 calls 0x5891f90.
  The expected type vtable leads to 0x5942330 and "a string". This
  helper unconditionally formats an unexpected unsigned integer.
  In the rebuilt specialization every nonempty byte sequence fails
  on this first byte. The observed suffix is still part of the FDE.
* The second field call at 0x4823d22 selects 0x58982c0, expectation
  "a sequence". Missing field one calls invalid_length at 0x4823e3f.
  The third byte at 0x4823d7a takes the inlined rejection path through
  vtable 0x649ae78, method 0x4d9c490, literal "tuple struct Token".
  At 0x4823eac a missing third element defaults to zero. The success
  stores at 0x4823eae..0x4823ed8 span 56 bytes. The second allocation
  frees 24 bytes per capacity unit. Counter at +16 is checked against
  -1, -2 and -3. All three overflow exits point to
  serde_core/src/de/value.rs:1096:17.

## Implementation and comparison

mt.rs supplies the derived visitor with SeqDeserializer over copied
slice bytes, as in the rmp-serde 1.3.0 bin fallback without allow_bytes
(src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs:608). The
invalid_length function pointer keeps the dynamic Expected argument.
The Token newtype accounts for the observed expectation. Its inner
type, the field names and the individual Tier fields remain model
choices based on src/node115-risk-margin-table-serde. The bin path
does not establish how regular arrays or maps load business state.

Two independent locked dependency builds and rustc 1.95.0 ThinLTO
runs give identical table STT_FUNC bytes and relocations. One first-party
window, 750/844 raw, 748/748 outside 24 four-byte PC-relative RELA
fields. No raw-equal window. Applying the observed destinations from
DEST to the object gives 844/844. These are target-side observations,
not addresses predicted by an independent linker. The CIE after pointer
resolution, CFA program, personality and LSDA including all eight
call-site rows agree via tools/unwind_compare_115.py. No claim of
identical placement of the .eh_frame records themselves.

The main build matches invalid_length (93 B), rmp_serde Error::custom
(154 B), the 16-byte Display adapter and the 25-byte Token expectation.
Its first two field calls use 102-byte visit_u64 bodies instead of the
114-byte u8 specializations. The additional fields.rs build exposes the
U8Deserializer ABI and uses a cold inlining threshold of 75. It reproduces
both 114-byte bodies, the two 25-byte expectations and the same 154-byte
custom body. The three vtable method relocations are followed in the
objects and in the target, including the imported serde_core string.
No extra registrations for helpers or alternate builds. Scope excludes
the enclosing decoder, the bodies behind the GOT, full data identity,
and whole-component equivalence. No gate change. Next test whether the
u8 calls and outer visitor can match in one build.

## Reproduce

From the repository root on Linux x86-64, fresh output directories.
Use the existing node115-risk-question-rmp Cargo.lock and unmodified
vendored dependencies for serde 1.0.229, rmp-serde 1.3.0 and
tikv-jemallocator 0.6.0. The probe itself is compiled by build.sh.
Only synthetic Rust tests run. No captured program is executed.

```sh
p=research/work-items/RE-007-risk-margin-bin
for i in a b; do
  cargo +1.95.0 build --manifest-path src/node115-risk-question-rmp/Cargo.toml --release --locked --offline -j5 --target-dir work/mt-deps-$i
done
bash "$p/run.sh" >work/mt.log
sed -n '/^node #115/,$p' "$p/offline.log" >work/mt-static.log
sed -n '/^node #115/,$p' work/mt.log | diff - work/mt-static.log
sha256sum -c "$p/MANIFEST.sha256"
objdump -d -Mintel --start-address=0x4823c60 --stop-address=0x4823fac artifacts/node/115/hl-node
python3 -B "$p/register.py"
make catalogue
make verify catalogue-check
```

Pass --write to run.sh to regenerate records.json and bodies.bin.
offline.log preserves raw object and target bytes, helper controls
and test output. Tests check layout, empty input, every first byte
alone and with a suffix against bin8 decoding, the later visitors
in isolation and regular array controls. Static controls shift the
window by one byte in either direction and flip bit zero at each of
844 positions. The mask distinguishes the 748 outside changes and
placement rejects all 96 changes inside the fields.
