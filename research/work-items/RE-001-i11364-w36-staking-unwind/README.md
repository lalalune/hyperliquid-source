# RE-001 / #11364 / #3929: four staking unwind records

Component: staking. Worker 36. Static inspection only; no captured or rebuilt
executable is run. New code and documentation are MIT.

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout: `cd58af84adce52eb3c971869190ee7c1fb470c99`.
Fetched origin/main: `5978c354e7b99cf9945660656bae326472edcff3`.
All replay inputs and the staking registry are unchanged between those commits
(checked explicitly; see `checks.json`). Existing unwind/LSDA packet names on
fetched main were inspected; no earlier compiled-unwind comparison for these
four staking windows was identified. Existing static frame observations are
not counted as new findings.

## Question and result

Do the already matched batch-5 staking bodies also reproduce their unwind
records and exception tables? Yes, within the precise normalization below.
This adds an unwind comparison dimension, not new reconstructed code windows.

| Authored name | Target ELF VA range | FDE VA | FDE bytes | CIE augmentation | LSDA |
| --- | --- | --- | ---: | --- | --- |
| delegated_wei | 0x4221a90–0x4221c9b | 0xe8b9e8 | 76 | zR | absent |
| checked_sum | 0x434f410–0x434f57b | 0xe9da28 | 52 | zR | absent |
| has_quorum | 0x36c7f70–0x36c8424 | 0x11eff04 | 68 | zPLR | 0x2bb020, 40 bytes |
| epoch_profiles | 0x36c7b30–0x36c7f6d | 0x11efeb0 | 84 | zPLR | 0x2baff8, 40 bytes |

Observations:

- Four complete code bodies (3,175 bytes) rebuild twice identically. They equal
  the target outside 27 compiler relocation fields (108 bytes); every field's
  kind, addend, symbol fragment, instruction form and target destination is
  checked using the existing batch-5 plans. None is raw equal before relocation.
- Four FDEs (280 bytes) are normalized equal; zero are raw equal. Range,
  augmentation length, CFA instruction bytes and padding agree without masks.
- Two distinct CIEs are referenced. The 24-byte zR CIE at 0xca6ed8 is raw equal;
  the 32-byte zPLR CIE at 0x103d604 is normalized equal. Per function this is
  2/4 raw-equal CIE references and 4/4 normalized-equal references.
- Both complete compiler LSDA sections are raw equal (80/80 bytes). Parsing
  consumes each 40-byte extent: five call sites, an action filter of -1 where
  present, an empty exception specification and three trailing padding bytes.
  No type-pointer entries or compiler LSDA relocations are present. Call-site
  ranges and landing pads remain within the associated function extent.
- Both personality references resolve through target slot 0x64efa28, whose
  R_X86_64_RELATIVE addend is 0x5cad7b0. The compiled CIE references
  `DW.ref.rust_eh_personality`, with an R_X86_64_64 relocation to
  `rust_eh_personality`. This records the binding; the personality body is not
  rebuilt or proved equivalent here.

## Reproduce and precise bindings

From repository root, with rustc 1.95.0 and Python 3.12.3:

```sh
python3 -B research/work-items/RE-001-i11364-w36-staking-unwind/replay.py
(cd research/work-items/RE-001-i11364-w36-staking-unwind && sha256sum -c MANIFEST.sha256)
```

The default replay recompiles twice serially in a temporary subdirectory of
this packet, deletes those temporary files, and checks committed measurements.
It never runs the rlib or target. The retained archive hash is an observation:
Rust metadata embeds the temporary directory, so that hash varies across replay
directories and is excluded from cross-replay equality. Selected ELF object
hashes and all comparison records must agree; two builds within one directory
must also produce identical complete archives. `--write` explicitly regenerates measurements.
The Rust source is the existing independently authored MIT
`../RE-008-node115-staking-identity-batch-5/probe.rs`; it is reused unchanged,
not decompiler output. Its contract helper limitations remain applicable.
The replay imports existing ELF/body readers and the existing LSDA decoder;
`measurements.json` binds every imported repository input by SHA-256.

The exact compile command, tool versions, archive/object/source hashes,
registry IDs, body bytes, raw FDE/CIE/LSDA bytes, unequal byte offsets, compiler
section names, object-relative record offsets, target ELF VAs and ELF section
VA/file-offset mappings are in `measurements.json`. Target starts are located
through the real `.eh_frame_hdr` table and checked against FDE pc_begin/range;
compiled FDEs are located through their PC32 relocation to the named function's
section. No comment seed is treated as a function boundary.

Normalization uses half-open, record-relative byte spans:

- Code: exactly four bytes per recorded compiler relocation; destinations are
  checked separately by the existing binding verifier.
- FDE: [4,8) CIE backreference and [8,12) pc_begin. For zPLR only, [17,21)
  LSDA PC-relative address. Each pointer is resolved before normalization.
- CIE: zPLR only, [19,23) indirect personality PC-relative address.
- LSDA: no normalization. No length, range, instruction, action or padding mask.

There are 3,505 rejected controls: one-bit changes to every unmasked byte in
each code/FDE/CIE/LSDA comparison, plus one-byte truncation of each comparison.
The initial parser's zPLR offset assertion was corrected before measurements;
JSON tuple/list representation was normalized for replay equality;
the truncation control also exposed bytearray slice extension at a terminal
mask. The final comparator checks equal lengths first and rejects out-of-bounds
masks. `offline.log` records the successful default replay.

## Checks and limitations

`make doctor` and `make verify` passed; `checks.json` preserves their evidence.
Ghidra is unavailable, but is not needed for this static ELF comparison.
Full suite and catalogue checks are assigned to the coordinator. No inventory
or literal interpretation was changed, so `make reproduce` was not required.

This is four selected staking functions, not a whole-component denominator.
No linked whole-object identity, personality implementation equivalence,
transitive helper/data closure, runtime unwinding behavior, whole-ELF equality,
or acceptance-gate advance is claimed. The raw FDE differences are placement
fields, not evidence of a frame-pointer or inlining mismatch. Personality
identity remains an inference from the recorded reference binding, not a new
code-body proof. Next question: extend the same unwind/LSDA checks to additional
staking functions with rebuilt drop paths and resolve personality code identity.
