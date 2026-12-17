# RE-002 #3929 · Rust core string search on Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Static offline evidence only.

## Observations

Four copies of StrSearcher::next_match call four separate copies of
TwoWaySearcher::next::<MatchOnly>. The prior rust-core registry sources
differ in 6 bytes per caller and 12 per helper. Rebuilding and placing
all 36 object relocations leaves zero differences over 3,624 bytes.
These are replacement candidates for existing windows. No new coverage
or gate credit follows. The offsets below index linked.bin in decimal.

| Caller VA (431 bytes) | Offset | Helper VA (475 bytes) | Offset |
|---|---:|---|---:|
| 0x15322e0 | 0 | 0x1539af0 | 431 |
| 0x155c720 | 906 | 0x156b330 | 1337 |
| 0x4740170 | 1812 | 0x4740fa0 | 2243 |
| 0x4751170 | 2718 | 0x4751410 | 3149 |

The verifier checks the eight exact readelf FDE ranges, complete instruction
decoding, local jump destinations and all call sites. It follows
research/byte-windows/dep-rust-core-01.json to the prior ThinLTO external
slots, sysroot imports and sysroot peer records and checks both prior
source hashes and original unlinked hashes. The fresh object alone supplies
code. Each zero disp32 field is filled with S + A - P using the observed
link map and object addend -4. No byte masks or target byte copies.

* The 20 previously outstanding fields are 4 PLT32 helper calls and
  16 PC32 references to distinct 24-byte panic locations. Each location
  matches the object including length, line and column. Its RELATIVE
  relocation points to the same 79-byte pattern.rs path at 0x4344a8.
  The object path comes from its own R_X86_64_64 reference.
* The 16 GOTPCREL calls resolve through RELATIVE slots 0x64df670
  (slice_error_fail at 0x16806c0) and 0x64df620 (panic_bounds_check
  at 0x1680cbf). Endpoint names rely on the registered body hashes
  and the new object's undefined symbols. The replay stops there.
* The vendor inventory agrees on the digest and compiler string.
  Neither core nor rust-core is an exact directory entry among 131
  vendor and 8 fork entries. Build provenance records the exact rustc
  revision 59807616e1fa2540724bfbac14d7976d7e4a3860. The linked
  path independently includes this revision.

## Interpretation and limits

The independent MIT probe instantiates the Rust 1.95.0 sysroot implementation
(MIT OR Apache-2.0) via the unstable pattern API. The verifier pins installed
rust-src pattern.rs and uses compiler sysroot metadata for code generation.
It remaps the local source prefix to the observed rustc prefix. ThinLTO,
-O and one codegen unit suffice here. The fat-LTO control emits a 475-byte
helper with a different unlinked hash. The probe function itself has no
claimed counterpart. This evidence supports stock core behavior in these
windows only. It cannot establish unique original build flags, upstream
caller identities, absence of private changes elsewhere, or full node linkage.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
GNU binutils 2.42, rustc +1.95.0 with rust-src. From the repository root
run the following. offline.log includes the compiler identity, per-FDE
output hashes, field targets and three rejected one-bit corruptions of
the captured caller in memory (opcode, Location displacement, direct call).
No captured program runs.

```sh
p=research/work-items/RE-002-node115-dep-rust-core-strings-proof
make doctor
make verify
python3 -B "$p/verify.py" >work/core-strings.log
cmp "$p/offline.log" work/core-strings.log
cmp "$p/linked.bin" work/core-strings-linked.bin
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
