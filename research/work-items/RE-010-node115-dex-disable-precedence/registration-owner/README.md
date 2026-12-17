# RE-010 #3920 RegisterAsset single-DEX check

dex-registry, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 68847f636f9d0f168bc6a896674aa24cc346011c.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) from repository root with
`bash research/work-items/RE-010-node115-dex-disable-precedence/registration-owner/replay.sh`.
Static only. Rust/Cargo 1.95.0 locked offline, binutils 2.42,
Python 3.12.3 and Capstone 5.0.7.

Proof of change: In ELF VA FDE 0x2c46270..0x2c472b3, zero deployer
retains RDX across the jump from 0x2c466b6, other allowed classes
reload it at 0x2c4694c. RSI = exchange +0x7c0. The call at 0x2c46968
uses slot 0x64e7c58 with R_X86_64_RELATIVE addend 0x446b170.
The log covers the entire destination FDE through exclusive 0x446b2e5.

The loop visits length [+16] rows from [+8] at stride 0x510. Comparing
zero minus qword +0x378 overflows only for INT64_MIN (Main sentinel).
It also skips byte +0x468 equal to 3 (DisabledState::M). For remaining
rows, pointer +0x4a0 leads to 16+4 bytes at +0x70. PCMPEQB, PAND and
PMOVMSKB require all lanes equal. Exhaustion yields 0x1a2. Equality
produces 0xf0 with 26 bytes from overlapping loads at 0x7d23a5 and
0x7d23af ("can deploy at most one DEX"). The caller copies the
non-success result at 0x2c46a32. The Rust error represents this reason
without modeling allocation, global initialization or output layout.

Test results: Base lacks check_creation_deployer. Patched src/dex-registry
passes 7 tests in each profile including class error precedence and existing
route bypass. compare.rs uses synthetic registry rows and the actual routing
API. Matched the static lane model for 14282/14282 fixtures, 13286 continue
and 996 duplicates. Two keys including zero, Main plus zero through two HIP-3
rows, each with four states and 21 address patterns. Changing skipped tag,
ignoring the last four bytes or stopping after first mismatch changes
648, 3624 or 360 results. The low-level row builder remains available for
loading state. This check applies specifically to new RegisterAsset requests
after prefix success. No compiled comparison, masks, registration or gate
request. Next investigate 0x2c59480 via 0x2c469dd and 0x2c4651c.
