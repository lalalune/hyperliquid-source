# RE-011 #3918 | MessagePack fixed bytes under EVM fields

Component evm, shared vendored-crates code. Base 34876bfa58. Linux x86-64
node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
What binary and human-readable forms do the field tails use, and which
copies agree after compilation?

## Observations

All addresses are ELF VAs. Each range below is start plus decimal length
from one .eh_frame FDE. Each row shares one compiled STT_FUNC across its
listed sites. The tail column identifies one E9 per site in the same order.
The census also scans all .text E8/E9 candidates and checks instruction
boundaries by linear Capstone decoding from the enclosing FDE start.
77 direct edges including tails. No claim of complete dynamic reachability.

| Field bytes | Writer starts | Field tails | Length | Raw equal | Outside relocations per site |
|---:|---|---|---:|---|---:|
| 8 | 0x298b760, 0x4e2db40 | 0x233afcc, 0x5b6a56c | 430 | 407, 409 | 406 |
| 256 | 0x298a920, 0x4e2e710 | 0x233b93c, 0x5b6a22c | 316 | 289, 292 | 288 |
| 32 | 0x298bad0, 0x3d40650, 0x4e2d940 | 0x233a186, 0x43cb1b6, 0x5b6b4cf | 511 | 480, 484, 484 | 479 |
| 256 | 0x3d40c60 | 0x43cb23a | 543 | 508 | 503 |
| 8 | 0x3d3f330 | 0x43cc36c | 433 | 412 | 409 |
| 20 | 0x3d40000 | 0x44fa6fc | 795 | 774 | 771 |
| 32 | 0x3d3fa20 | 0x43cbf1b | 285 | 264 | 261 |
| 256 | 0x3d40b30 | 0x43cb7bc | 290 | 265 | 262 |

The 32-byte writers at 0x298bad0, 0x3d40650 and 0x4e2d940 test +26.
For example 0x3d4071e and 0x3d40732 append c4 20, then 0x3d4074a
loads the two 16-byte halves. Three growth paths call 0x43bd910.
The other branch stores 0x7830 little endian and formats 64 hex digits.
The +10 writer at 0x3d3fa20 passes 32 in ecx to 0x4199e30 via
0x3d3fad7 and passes 66 in edx to 0x41c6110 via 0x3d3fb14.
This distinction also occurs inside the state sequence consumers.
At 0x412c1b6 and 0x412c253 the same caller 0x412be10 uses both
0x3d3fa20 and 0x3d40650. The 0x2232a20 and 0x52ad800 callers
reach 0x298bad0 and 0x4e2d940 at 0x2232e63 and 0x52adc4c.

## Interpretation and comparison

probe.rs instantiates Alloy FixedBytes with an owned Vec serializer and
rmp_serde::to_vec / to_vec_named. The first four rows select the upstream
Serialize implementations. The last four use borrow.rs, an independent
model of a referenced writer with serialize_bytes outlined. Taking the
slice callback's address keeps its length argument. This constrains the
call ABI and leaves the concrete referenced sink open. The helper bodies,
including SSSE3 encoding and std_detect initialization, remain separate.
The 256-byte input is consistent with a bloom field. Sizes alone cannot
distinguish aliases of FixedBytes. The 299-byte siblings at 0x298c640 and
0x4e2f1f0 already have owners in RE-011-node115-evm-block-writers.

Eight distinct bodies (3,603 bytes stored once) cover 12 disjoint FDEs.
Zero raw-equal, 12 relocation-qualified, 5,068/5,371 bytes equal raw,
5,031/5,031 outside 85 four-byte ELF PC32, PLT32 or GOTPCREL fields,
all addends -4. Every reference has a unique destination per symbol
within a site and distinct symbols resolve distinctly. The three 511-byte
sites use different string, reserve and SSSE3 destinations. All digit
tables equal 0123456789abcdef at 0x455d40. The two RELATIVE cache slots
and memcpy/memset GLOB_DAT entries are resolved in census.json alongside
target bytes, FDEs and helper extents. CFI matches excluding the CIE
reference and initial PC. No LSDAs or direct vtable operands. Final
placement, CIE contents, helper equivalence and whole component identity
remain open. These dependency comparisons add no first-party bytes.

Two additional targets 0x298b910 and 0x4e2e400 remain unmatched.
Their 440-byte bodies call an outlined length writer before the 256-byte
copy. The 543-byte specialization in row four inlines the header.
Next isolate write_bin_len from write_bin across codegen units.
No gate change.

## Reproduce

Repository root, Python 3.12, pyelftools 0.33, Capstone, rustc and Cargo
1.95.0. Use the existing RE-011-node115-evm-block-writers/harness lock
with alloy-primitives 1.7.3, const-hex 1.14.0, rmp 0.8.14 and rmp-serde
1.3.0. If needed populate the locked cache with cargo +1.95.0 fetch
--locked --target x86_64-unknown-linux-gnu --manifest-path
research/work-items/RE-011-node115-evm-block-writers/harness/Cargo.toml.

~~~sh
D=research/work-items/RE-011-evm-fixed-rmp-3d40650
python3 -B "$D/census.py" >work/fixed-rmp.log
cmp "$D/offline.log" work/fixed-rmp.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_evm_tx_rmp_structs_115
make verify catalogue-check
~~~

The script makes two fresh cargo build --release --offline --locked
-p evm_ser -j5 builds. It compiles each width with rustc --edition=2021
--crate-type=bin --emit=obj -Copt-level=3 -Coverflow-checks=y -Clto=thin.
PLAN gives each -Ccodegen-units and -Cllvm-args=-inline-threshold.
The initial exact JSON replay failed on numeric .llvm. module suffixes
of promoted literals. Raw names are preserved. Two local builds allow a
bijection of those suffixes only. A second checkout reproduced the same
code but changed path-dependent Rust 17h hashes, anon. hashes and object
CIE displacements. Against the saved record the replay also permits a
bijection for each of those two hash classes and a different CIE pointer
at FDE bytes 4..8. The pointer must refer back to a bounded CIE with ID
zero. Code, literal data, symbol stems, binding relationships, CFI and
all other record bytes must agree. No code is patched.
Use --write --register followed by make catalogue for regeneration.
Only independent Rust tests execute. They cover binary and hex framing,
short writes and capacity transitions. offline.log also records shifted
call targets, extent, opcode and missing or duplicate relocation controls.
