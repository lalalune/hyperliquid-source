# RE-001 / #11387 / #3929: TLS version evidence and rejection limits

Component: foundation / public transport dependencies. Target: Linux x86-64
node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and refreshed origin/main input checks are in `provenance.json`.
All authored changes belong to this standalone packet. No registry or gate changes.

## Findings

The retained compiler bodies support **candidate** versions tokio-native-tls
0.3.1 and native-tls 0.2.14, not exact release pins. Direct replay of 14 selected
complete target FDEs produces 11 relocation-qualified matches, zero raw-equal
matches and three residual mismatches. Nine qualified bodies are attributed to
tokio-native-tls; two to native-tls. The denominator is this explicit selected
set, not all TLS code. Each source slice and target body is independently hashed;
FDE ends come from the actual target `.eh_frame` via readelf.

The two native-tls matches are `imp::TlsConnector::connect` at
`0x15d1650..0x15d1876` and `imp::MidHandshakeTlsStream::handshake` at
`0x2631a70..0x2631b84`. They have respectively 498/550 and 260/276 raw-equal
bytes, with 60 and 16 recorded relocation bytes excluded. No other operands
are masked. The full list, recorded relocation intervals, source provenance,
residual offsets and eleven one-bit rejection controls are in `measurements.json`.
These reuse retained public-build objects; no fresh source compilation occurred.

Three same-extent native-tls 0.2.14 candidates fail that comparison:

| Target FDE start | Length | Residual bytes outside relocations | Observation |
|---|---:|---:|---|
| `0x1725b10` | 308 | 10 | Three register-only instructions appear in a different order. |
| `0x15d1880` | 335 | 67 | Candidate direct CALL vs target indirect CALL, followed by shifted instructions/branch offsets and different NOP length. |
| `0x17259c0` | 335 | 67 | Same encoding pattern as the preceding shutdown candidate. |

`residuals.txt` preserves both sides at each affected instruction. The first
case reorders MOVD and two MOV instructions on disjoint destinations. The
shutdown candidate's five-byte CALL at offset 134 corresponds to a six-byte
indirect CALL in the target. This is evidence of encoding/layout differences,
not proof that native-tls 0.2.14 is the wrong release. Callee equivalence and
whole-body semantic equivalence are not established. No instruction rewriting,
extra masking or byte transplantation is used to turn these into matches.

Static ELF relocation parsing additionally recovers **19** plausible Rust
Location records: 18 for tokio-native-tls/src/lib.rs (three each at
124:13, 195:17, 249:1, 274:35, 310:5 and 363:39) and one for
native-tls/src/imp/openssl.rs:90:10. These are line/column constraints for a
future source-version comparison, not version strings. Thirty-seven direct
RIP-relative LEA references to these records are validated at instruction
boundaries by decoding their containing FDEs. This search covers only that
LEA encoding, not every possible indirect reference.

In particular the native-tls record at VA `0x64960b8` has a RELATIVE relocation
to the 67-byte path at `0x44057f`. The LEA at `0x475c765` references it from
FDE `0x475c2e0..0x475c7f1`; `native-location.objdump.txt` gives surrounding
instructions. The unrelocated pointer word in the raw Location record is zero;
the path pointer is recovered from the relocation addend. Addresses throughout
are ELF virtual addresses; file reads use PT_LOAD mappings.

## Exact version blocker and next step

Neither crate's source tree is available within this assigned checkout. The
retained harness locks and compiler census identify comparison inputs; they do
not identify the captured build's lock. Adjacent-release sources and fresh
builds are unavailable under the offline/no-download scope. Therefore neither
version is exact, no release range is inferred, and neither residual mismatch
excludes the candidate release. Next obtain authorized licensed neighboring
release sources, compare the seven distinct Location line/column constraints,
and compile changed functions with the retained harness configuration. Preserve
these encoding differences rather than treating them as release discriminants.

## Replay and validation

From repository root, on Linux with Python 3.12.3, pyelftools 0.33, Capstone
5.0.7 and GNU binutils 2.42:

```sh
p=research/work-items/RE-001-i11387-r6w16-tls-version-evidence
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Default replay is read-only and compares deterministic measurements and raw
residual disassembly. `--write` regenerates only those two packet files. It uses
`readelf --debug-dump=frames` and Capstone x86-64 default disassembly; no CFG
inference or target execution. `offline.log` records the exact replay output.
The target hash, source body hashes, target body hashes, full FDE extents and
relocation bounds are asserted. Eleven qualified comparisons reject a one-bit
change at an unmasked byte; the three original unmatched candidates are retained
as negative results. Input hashes are in `measurements.json`; latest origin/main
checks for the retained comparison inputs are in `provenance.json`.

`make doctor`, `make verify`, and `make reproduce` passed; verbose logs are in
ignored `work/w16-{doctor,verify,reproduce}.log`. Baseline and final full-suite
and catalogue checks are coordinator-owned per assignment. This packet performs
no build, no target execution, and no networking other than the authorized Git
fetches. Compiler sections are inherited evidence, not newly independently
rebuilt objects. Helper implementations, relocation destinations, runtime
behavior, licensing/source closure, exact features and whole-ELF identity remain
outside this audit. No completion gate is requested.
