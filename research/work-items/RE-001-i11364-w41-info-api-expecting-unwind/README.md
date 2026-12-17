# RE-001 / #11364 / #3929: info-api expecting unwind records

Component: **info-api** only. Target: Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New packet by worker 41; no existing source, registry or catalogue changes.
New Python is MIT; the build reuses the repository's independently authored MIT Rust.

## Question and result

Do the 41 registered `NodeInfoRequest` diagnostic `Visitor::expecting`
functions also reproduce their unwind records? **Yes, under the explicit
address-field normalization below.** This resolves an unmeasured unwind
comparison for this bounded info-api family, not component or node identity.

| Measurement | Result |
| --- | ---: |
| Functions / compared code bytes | 41 / 1,025 |
| Code bodies equal outside the actual object relocation | 41/41 |
| Complete target FDE bytes | 820 |
| Raw-equal complete FDE records | 0/41 |
| Normalized-equal complete FDE records | 41/41 |
| Raw-equal referenced CIE records | 41/41 (one distinct 24-byte CIE) |
| Range / augmentation / CFI and padding equal | 41/41 |
| `.eh_frame_hdr` start-to-FDE bindings verified | 41/41 |
| LSDA / personality records | 0 / 0 |
| Corruption controls rejected | 123/123 |

These are 25-byte tail-call functions. Their FDE program tail is four zero
bytes (empty augmentation plus padding), with no frame transitions. The CIE
supplies the entry CFA and return-address rules. This is a small leaf-family
result, not evidence about cleanup paths or complex stack frames.

## Evidence and precise bindings

`measurements.json` contains every exact ELF VA and target file offset, complete
raw target/object FDE and CIE hex, compiled symbol, object `.eh_frame` offset,
raw body hex, differing byte offsets, compiler flags and hashed inputs.
`checks.json` records the checkout/reference commits, fetched-main input comparison,
prior-unwind search scope and tool/check provenance. The source mapping comes from
`RE-001-node115-first-party-byte-census/census.py`; current membership and extents
are checked against `research/byte-windows/fp-info-api.json` on every replay.
No inventory-wide denominator is inferred.

For example, `ActiveAssetData` is at VA `0x27737f0..0x2773809`, with FDE
at VA/file offset `0xd55d14` and CIE at VA `0xca6ed8`. Its target FDE is
`1000000040ee0a00d4daa1011900000000000000`, versus freshly compiled
`1000000044220000000000001900000000000000`.
The raw difference is entirely in offsets 4–11: the CIE back-reference
and PC-relative initial location. Replay normalizes **only** those eight bytes,
retaining record length, range, augmentation and every CFI/padding byte.
The source initial PC is identified through an `R_X86_64_PC32` relocation to
the compiled function section, with zero function offset. The target start
is independently decoded from its FDE and checked against `.eh_frame_hdr`.
The referenced CIE bytes match without normalization (`zR`, no personality/LSDA).

Code comparison masks only the actual four-byte object relocation field,
`[14,18)`, for the diagnostic string's PC-relative displacement. Replay also
checks that the target instruction resolves to the exact expected string and
that the compiled relocation refers to the same bytes. The indirect tail call
is present in the matched body, but its dynamic vtable destination is outside
this packet. There is no byte transplantation or captured execution.

## Replay and checks

From repository root on Linux x86-64 with rustc 1.95.0 installed:

```sh
python3 -B research/work-items/RE-001-i11364-w41-info-api-expecting-unwind/replay.py
(cd research/work-items/RE-001-i11364-w41-info-api-expecting-unwind && sha256sum -c MANIFEST.sha256)
```

Default replay compiles fresh and compares the complete measurement document;
`--write` regenerates it. It uses one rustc process, no Cargo/network, and a
self-cleaning temporary directory inside this packet. Source is the existing
`src/node115-first-party-byte-census/src/lib.rs` with its four modules, not a
captured binary. Flags: `--edition=2021 --crate-type=rlib
--crate-name=node115_first_party_byte_census -C opt-level=3
-C overflow-checks=yes --emit=obj`. Compiler: `rustc 1.95.0
(59807616e 2026-04-14)`. No linker is invoked.

Two fresh builds produced identical measurements. For every FDE, replay rejects
a range-bit change, a CFI/padding-bit change, and a truncated record after the
same normalization used in the positive comparison. `replay.log` preserves the
focused result. An initial development assertion incorrectly expected the code
relocation at offset 13; inspection established offset 14. That assertion was
corrected; the actual relocation and all raw differences remain in the record.

`make doctor`, `make verify` and `make reproduce` were invoked with verbose
logs in `work/w41-*.log`; final statuses are recorded in `checks.json`.
Full tests/catalogue are coordinator-owned per assignment and not claimed here.

## Limits and next question

No acceptance gate or code-byte credit is requested. The 41 selected functions
share trivial unwind programs; equal CFI alone cannot identify them, which is
why symbol, complete body, literal and registry bindings are also required.
The search for previous unwind comparisons is limited to the tracked packet
paths and address forms recorded in `checks.json`; it is not a universal claim
about unindexed evidence. Helpers, runtime vtables, other info-api functions,
LSDA cleanup/type/action tables, global header reconstruction and whole-ELF
identity remain outside this packet. Next: compare a rebuilt non-leaf info-api
handler with landing pads and retain any exception-table disagreements.
