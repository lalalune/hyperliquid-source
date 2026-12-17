# RE-015 • Issue #3909 • Cross-CGU AwsName visitors

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d79bd6731. The [parent scan](../xrefs.json) records exactly
three direct references to 0x63f8788. This packet places all three
existing visitor windows. The captured program and probe were never run.

| FDE start | Interpretation | Equal before | Fields | Equal after | Jump block |
| --- | --- | ---: | ---: | ---: | --- |
| 0x14bf120 | MessagePack bytes | 5,724 | 16 | 5,788 | 0x4641c0 |
| 0x14c07c0 | JSON string | 2,774 | 3 | 2,785 | 0x464370 |
| 0x14c12b0 | MessagePack string | 2,544 | 3 | 2,556 | 0x4643a0 |

## Reconstruction

The [probe](probe.rs) instantiates the public Serde derive on the
79 explicit discriminants from src/global-constants/src/aws_name.rs.
The wrapper and deserializers retain both error specializations under
ThinLTO. This isolates wire spelling and discriminant order. The crate's
classify_bytes exposes only the tag or unknown sentinel. Strings are
matched without trimming and the lossy path feeds the error diagnostic.
The Rust tests cover all tags and appended NUL, space and invalid UTF-8.

The [unlinked bodies](source.bin) reproduce the previous [byte
visitor](../../RE-001-node115-first-party-serde-wave3-census/) and
[string visitors](../../RE-001-node115-first-party-byte-census/).
All placement inputs are chosen before reading the three target bodies.

* Scan aligned .rodata for S + A − P for the first entry and require
  a unique full match for each block of 108, 12 and 12 compiler entries.
* Of the two [verified arrays](../names/), choose the one whose first
  spelling is closest to the matched block. Check the compiler table's
  1,264 bytes, all 79 absolute relocation fields, spellings and lengths.
  The other array has the same strings and fails all three code checks.
* Resolve the object symbol for each unknown_variant call and require
  the matching [published-crate helper](../../RE-002-node115-rmp-serde-json-monomorph-census/)
  hash. Choose among duplicate copies via independent ChainName calls
  at 0x14be010 + 122 and 0x14be0b0 + 133. They select 0x14a1970
  (132 bytes) and 0x159abc0 (139 bytes). The helper check normalizes
  only the earlier census's four-byte relocation fields. Neither
  helper receives new credit.
* Use the [external slot census](../../RE-002-node115-thinlto-external-slots-link/)
  for from_utf8_lossy, sdallocx and _Unwind_Resume.

Apply the compiler's PC32, PLT32 and GOTPCREL fields, retaining
[all destinations](records.json) and [linked code](linked.bin).
All 11,129 bytes agree without masks. The three CIE and linked FDE
comparisons agree, including 24 LSDA bytes for visit_bytes. All 22
individual +8 shifts, substitutions of the wrong error specialization
and corrupt object fields fail. The registry replaces the existing
three sources in place. No new coverage, whole-component denominator
or identity gate follows from these placements.

## Offline replay

Use Python 3.12, Capstone 5.0.7, rustc 1.95.0 (59807616e), the local
Cargo cache and [lock](Cargo.lock). The profile specifies edition 2021,
opt-level 3, ThinLTO, overflow checks and tikv-jemallocator 0.6.0.
The probe uses serde 1.0.229, serde_json 1.0.154 and rmp-serde 1.3.0
as in the earlier wave. Exact source dependency versions remain unknown.

```sh
p=research/work-items/RE-015-node115-constants-lazy-selectors/visitors
CARGO_BUILD_JOBS=8 python3 -B "$p/verify.py"
python3 -B -m unittest -v tests.test_constants_name_visitors_115
cargo +1.95.0 test --offline --locked --manifest-path src/global-constants/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
