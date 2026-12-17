# RE-015 • Issue #3909 • StaticConfig default order and JSON error helpers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5eaf8134e56edc0516894241bbf1ee52646a7311`. All coordinates are ELF VAs.

## Observation and implementation

At 0x1775e19 the outer parser calls 0x17771b0. Inside it, the sequence
case compares ']' at 0x1777a1a and calls through 0x64e23f8 at 0x1777a21.
The object branch initializes the missing tag to 79 at 0x1777277,
branches on '}' at 0x17772b0, and tests that tag at 0x1777a37 before the
call at 0x1777a3b. Both indirect calls resolve by R_X86_64_RELATIVE to
0x1773fd0 (read_aws_name_fallback). After successful return the outer
parser checks the remaining bytes with mask 0x100002600 at 0x1775e3d
and calls peek_error at 0x1775ead on failure.

This orders the potentially panicking default before the document end
check. In src/global-constants/src/static_config.rs the old check ran
first. The regression test observed zero calls for `{} garbage` on the
base. It now observes one, verifies panic propagation, and checks that
a returning default still yields TrailingCharacters. Malformed containers
and an explicit name bypass the default. No captured program was run.

## Single-build comparisons

Use the [existing licensed dependency harness](../RE-015-i3909-cgu-reloc-placements/harness/)
with two Cargo-generated lockfiles. Both use serde 1.0.230, memchr 2.7.6
and tikv-jemallocator 0.6.0 as global allocator. Only the serde_json version
and checksum differ. Rust 1.95.0 (59807616e), edition 2021, release
opt-level 3, ThinLTO, overflow checks, and -Csave-temps. The probe models
the deserializer with serde derive. It is separate from the independent
parser tested above. Crates.io sources are unmodified and retain their licenses.

| serde_json | Complete FDEs | Equal before placement | Equal after placement | Shift failures |
| --- | ---: | ---: | ---: | ---: |
| 1.0.149 | 37/40 | 16,783/18,450 | 18,450/18,450 | 436/436 |
| 1.0.152 | 40/40 | 21,279/23,050 | 23,050/23,050 | 466/466 |

The 1.0.149 run lacks the required unlinked hashes at 0x1773070,
0x1776dc0 and 0x1777080. Both builds supply the 102-byte peek_error
(0x1775ee0) and 71-byte error (0x1776c20) from global_constants
objects, including their 7 and 5 real four-byte relocations respectively.
These comparisons cannot uniquely identify the vendor version.

Decode every intersecting .eh_frame record in [0x1772f80, 0x1778ad7).
Check a one-to-one registry join, require complete compiler sections
with the prior unlinked SHA-256, and consume each section once.
Reuse the individual window reports' placements including the
[12 JSON locations](../RE-002-node115-constants-json-locations-link/)
and [reader bindings](../RE-002-node115-json-reader-error-copies-link/).
Apply S + A − P to the compiler's zero fields and compare every byte
without masks. Each individual destination shifted by eight fails.
The two equally shaped String formatter bodies and the two Once
thunks admit equivalent assignments. This checks existing bindings
against fresh code, without independently deriving every data identity.

For 1.0.152 all CIEs and 556 bytes of exception tables agree after
placement. 39 FDEs agree exactly after linking. At 0x1778770 the
target record has four extra zero DW_CFA_nop bytes and the corresponding
length increase. For 1.0.149 this also occurs at 0x17771b0.
Preserve separate linked and target hashes. Only allow zero or four
additional terminal zeros, checking the complete remaining CFI and both
length words. Frame and LSDA addresses come from the target inventory.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 for the imported unwind reader and a populated Cargo cache for both locks:

```sh
p=research/work-items/RE-015-node115-constants-json-default-order
CARGO_BUILD_JOBS=8 python3 -B "$p/verify.py"
python3 -B -m unittest tests.test_constants_json_default_order_115 -v
cargo test --offline --locked --manifest-path src/global-constants/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Records](records.json) retain the two comparisons. [Offline log](offline.log)
includes the regression failure and replay. No new or overlapping registry
entries. The catalogue's 51 implementation windows split into 22 raw and
29 normalized-only. The 17 constants-allocated dependency windows remain
separate. The two reader copies retain their foundation allocation.
Cross-CGU callers, data ownership, the whole-component denominator and
identity remain open. Next check the independent callers of STATIC_CONFIG.
