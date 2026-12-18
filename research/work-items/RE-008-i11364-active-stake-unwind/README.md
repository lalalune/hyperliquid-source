# #3928 / #11364: active stake projection unwind records

Component: staking, Slice C, ELF VAs >= 0x4000000. Target: Linux x86-64
node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source revision: `d20f8d5f38`; independently authored MIT Rust is reused from
`RE-008-i3928-current-stakes-115` and `RE-008-i3928-active-signer-filter-115`.
This packet answers whether their previously matched code also reproduces
unwind and exception metadata. No new code windows or gate changes.

## Observations

| Function | Code range | Target FDE VA | Compiled/target FDE size | Result |
| --- | --- | --- | --- | --- |
| Current stake projection | 0x4224130..0x42242b0 | 0x1297bfc | 64/60 | Four extra compiler padding bytes |
| Active signer predicate | 0x42302d0..0x4230408 | 0xe8cf04 | 76/76 | Normalized equal |

Both builds reproduce 696 code bytes with zero differences outside compiler
relocations. The existing strict comparators check every relocation symbol,
kind, addend and destination. The existing packets retain callee/variant
checks; their limitations still apply. No target operand enters compilation.

The predicate's zR CIE at 0xca6ed8 is raw equal. Its normalized FDE agrees
including all CFI and padding. The projection's zPLR CIE at 0x103d604 agrees
after personality-pointer normalization. Its five call-site entries and
complete 40-byte LSDA section at 0x332e10 are raw equal, including trailing
padding. Its action chain contains filter -1 and an empty exception
specification; no type pointers occur. The target personality slot resolves
to the existing `rust_eh_personality` binding at 0x5cad7b0. This packet does
not independently reconstruct that personality.

The projection's compiler FDE is the final FDE in its object and includes
four additional DW_CFA_nop bytes. This is an observed position/padding
correlation, not proof of the original codegen partition. It remains a
reported mismatch: neither its FDE length nor padding is declared equal.
Both `.eh_frame_hdr` entries are parsed with the target header encodings;
each initial PC resolves to the actual measured FDE. Header initial-PC and
FDE-pointer bytes are retained. The whole header is not reconstructed.

## Reproduction and controls

```sh
p=research/work-items/RE-008-i11364-active-stake-unwind
python3 "$p/verify.py" --rebuild
python3 -m pytest -q "$p/test_unwind.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, GNU ar 2.42, rustc 1.95.0 (full version in records.json),
pyelftools 0.33. Build options are inherited from the original committed
verifiers: rlib, edition 2024, opt-level 3, checked overflow, 16 codegen units.
Two fresh compilations per function must yield identical object hashes and
records. Scratch archives remain under ignored `work/` and are removed.
No captured ELF executes. The Python tests invoke only the independent
Rust reconstructions for their synthetic boundary cases.

`records.json` preserves input hashes, unmodified compiler/target FDE and CIE
bytes, normalized records, complete LSDA bytes, body bindings, and header
entries. Normalization resolves CIE backreferences and initial-PC/LSDA fields;
CIE personality operands are compared by name. No CFI instruction or LSDA
byte is masked. There are 212 rejected corruption controls: one-bit changes
to every normalized CFI/CIE/LSDA byte, field truncations, altered function
range, personality and type references. Controls use the same acceptance
predicate as the positive comparisons, including the precise four-NOP
mismatch assertion. Existing body rebuild verifiers independently reject
wrong callees, changed displacements and equal-code semantic variants.

## Validation and remaining gaps

`offline.log` records two builds, controls and focused pytest results.
The resumed body packets pass all four rebuild verifiers, 7 MessagePack
Rust tests, 1 JSON Rust test and 2 projection pytest tests.
`make doctor` succeeds; Ghidra is unavailable and unnecessary for this static
ELF work. Initial `make verify` authenticates artifacts and imports but fails
on an existing packet digest mismatch for
`../../../src/node115-execution-order/lib.rs`; it is not repaired here.
No inventory or literal analysis is changed, so `make reproduce` is not
applicable. Repository check results are retained in checks.log.

This is two selected metadata comparisons, not denominator closure. Full
callee/data equivalence, original object placement, runtime unwinding,
whole-ELF equality and staking identity remain open. Next: reconstruct the
active weight builder at 0x4224b30 and compare its cleanup paths.
