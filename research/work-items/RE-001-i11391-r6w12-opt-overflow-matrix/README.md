# RE-001 / #11391 / #3929: optimization and overflow differential

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: build provenance / foundation dependency evidence. Observation and
scoped inference; no completion gate or additional coverage claimed.

Base: `9228a69fadf2d3badc918016d2f1c26ffce01662`. After a second authorized
fetch, relevant source, seed, build-plan and FDE-tool paths were unchanged at
`origin/main` `9c21f0823fa90faa4e4fbad45ffc54163eabf59c`.
All changes are confined to this new packet. Prior branch and commits remain.

## Question and result

Does changing only optimization level or overflow checking reproduce two
previously matched dependency functions? The licensed repository source
`src/node-runtime/vendor/zmij-1.0.23` is compiled directly with rustc 1.95.0,
without running the library or captured executable. Seed selection is the two
`zmij` records in `RE-002-node115-vendor-overflow-census/census.json`. The replay
checks their target hashes and exact unwind-described extents directly against
#115. This is a selected two-window denominator, not a function census.

| Target ELF VA | Length | Unmasked equal bytes | Relocation bytes |
| --- | ---: | ---: | ---: |
| `0x5d0e880..0x5d0eadb` | 603 | 531 | 72 |
| `0x5d0eae0..0x5d0ed54` | 628 | 556 | 72 |

Only **opt-level 3 / overflow-checks=yes** reproduces both bodies in the primary
12-build matrix (levels 0, 1, 2, 3, s, z crossed with yes/no). Thus 0/2 are raw
equal and 2/2 relocation-mask equal, covering 1,087 unmasked bytes of 1,231.
Each function has 18 compiler relocation fields of four bytes. No instruction
relaxations, padding, byte transplantation or truncation are used.

At checked O2 the two candidate lengths are 631/606, versus 628/603 at O3;
none of the other levels has a matching complete extent/body. At unchecked
O1/O2/O3/s the out-of-line `to_decimal` functions are absent from emitted objects.
At unchecked O0/z they exist but do not match. Absence is reported explicitly,
not scored as an equal or mismatching byte sequence. The full rlib symbol tables
are inspected; this packet does not claim that inlined arithmetic is absent.

Three supplemental negative controls remain in the matrix:
- Explicit `-C lto=off` at O3/checked produces 728/697-byte candidates, neither
  matching. Omitted LTO and explicit off are not interchangeable here.
- `--cfg 'opt_level="s"'` at checked s and z reproduces the build script's
  size-profile cfg choice; neither matches. The primary matrix holds cfg fixed
  to isolate the compiler flag. These supplemental builds vary cfg separately.

## Reproduce

From repository root, offline, Linux x86-64 with rustc 1.95.0, GNU ar/readelf,
Python, pyelftools and Capstone installed:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i11391-r6w12-opt-overflow-matrix/replay.py
(cd research/work-items/RE-001-i11391-r6w12-opt-overflow-matrix && sha256sum -c MANIFEST.sha256)
```

The default replay recompiles sequentially (one build job), validates target
identity/bounds, compares all emitted selected functions against both target
windows, runs corruption controls, and checks recorded results exactly.
`--write` regenerates measurements, raw candidate bodies and disassembly.
Temporary rlibs are under ignored `work/r6w12/matrix/`. No target execution,
network, cargo resolution or build-script execution occurs.

`measurements.json` contains exact commands, all 15 build outcomes, source file
hashes, seed hash, tool versions, raw target bytes/hashes, every candidate size,
relocation record, mismatch/absence result and corruption controls.
`raw-bodies.json` preserves every selected candidate, including failures.
`matched-disassembly.txt` shows both target bodies and O3/checked candidates.
The unmodified upstream source retains its MIT license; this packet's Python
and documentation are independently authored under the repository MIT license.

Fixed options: edition 2021, rlib, x86_64-unknown-linux-gnu, 16 codegen units,
x86-64 baseline CPU, unwind, PIC, embed-bitcode=no, debug-assertions=no, no
explicit LTO flag except the named negative control. No explicit feature cfgs
are set except the named size controls. The upstream build script uses no
additional semantic cfg for rustc >=88 at numeric optimization levels.

## Evidence and controls

FDE extent membership supports bounded comparisons; it does not alone establish
source identity. Full emitted STT_FUNC size, mangled `zmij::to_decimal` path,
seed provenance and complete non-relocation equality supply the additional
comparison evidence. The two generic instantiations are compared against both
target windows; no unstable hash suffix is treated as a type identity.

All 8,696 single-bit changes to unmasked candidate bytes are rejected, as are
one-byte truncation and extension for each match. The masks come only from
emitted ELF relocations. Target bytes and all 11 source/config/license inputs
are SHA-256 bound. Wrong target identity fails before compilation.

`make doctor verify` passed on the base (log under `work/r6w12/doctor-verify.log`):
analysis ready, exact rebuild not ready; artifact signatures, imports and
10,003 packet manifests verified. Final replay and manifest results are in
`validation.log`. Full-suite/catalogue validation belongs to the coordinator.
No inventory or literal interpretation was changed; `make reproduce` was not run.
An exploratory lookup of an absent `u.rs` and an incorrect JSON key failed;
both were corrected by inspecting the actual tree/schema before measurement.

## Inference, proposal and limits

`build-plan-proposal.json` proposes **scoped inferred** O3/checked evidence,
while retaining the two global profile fields as unresolved. These are direct
flag comparisons, stronger than counting matching manifests, but not exact
original invocations. Unknown source changes, per-package overrides, other
CGU/CPU/LTO choices and explicit source checks can invalidate generalization.
The 50,151-site aggregate is not remeasured or used as proof of a global flag.

Relocation destinations, panic Location data, tables, helper bodies and whole
ELF equivalence remain unvalidated here. Masked equality is not raw equality
or behavioral equivalence. The LTO control constrains this source/compiler
configuration only; it does not settle whole-program LTO mode. Next question:
repeat the controlled matrix on a matched first-party crate, preserving its
actual crate graph and testing package overrides before promoting a root-profile
claim. No shared build-plan, registry, source or generated files were edited.
