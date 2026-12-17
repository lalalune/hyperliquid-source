# RE-001 #3929: preserve the partial erase replay alongside a distinct registration

Scope: only this packet's replay and `tests/test_l1_shared_agent_erase_partial_115.py`.
Base: `fb902e17b6a05d0b0f6a9669987d044804705360` (origin/main fetched for worker 33).
Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF comparison only; neither captured nor rebuilt ELF was executed.

## Observed blocker

On the unchanged base, the exact command

```
python3 -B -m unittest discover -s tests -p test_l1_shared_agent_erase_partial_115.py -v
```

reported three tests: one failure (`test_not_registered`), one error
(`test_packet_replays`), one pass. The original verifier was also invoked directly:
it built successfully offline, then raised `ValueError: drift in records.json`.
The previously missing locked dependency is available; no dependency or lockfile
change was needed. The prior source and records remain at their original hashes.

A separate static build/inspection with the original verifier's `build`, `target`,
`digest`, `rows` and `compare` functions established:

- Source body hash, comparison object, target locations and FDE match the archived record exactly.
- Only the first two probe Location path strings differ: checkout prefix
  `/home/user/hl` became `/home/user/jobs/6`. Both retain the exact suffix
  `src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/core/entry.rs`
  and line/column `202:26`. The third Location remains `l1/src/lib.rs:506:28`.
- The original body SHA-256 remains
  `f1a48ba3211ab83178cf0c8088b21745761093078a78f881925e3d83c9b198d3`.
  Its ten non-relocation differences remain exactly
  `[903, 904, 906, 907, 908, 909, 910, 912, 913, 917]`.

The replay now accepts only those two exact current-checkout paths and restores
the historical prefix for serialized comparison. It preserves all other path,
line, column, byte, hash and relocation checks. It does not rewrite `records.json`,
`body.bin`, source, dependencies, or historical results.

## Distinct registration, not replacement of this candidate

The obsolete negative assertion covered *every* overlap of the target range.
The loaded registry now contains exactly one overlap, with this complete identity:

- ID: `node115-i3914-l1-shared-agent-erase-3be79a0`, component `l1-shared`, target `node115`.
- Exact FDE range: `[0x3be79a0, 0x3be7e79)`, 1,241 bytes.
- Target body SHA-256: `857f8d1b489ea3e02ca94392b0bdb2c2eeda5ad438a38409aafb228386b409ae`.
- Source: `research/work-items/RE-010-node115-agent-erase-identity/body.bin`,
  binary encoding, offset 0, length 1241, SHA-256
  `de3a9b33fcae79dae8d0f8d6f6999fb1081789bfdb439e38c28986f6f3e51413`.
- Evidence and relocation path: `research/work-items/RE-010-node115-agent-erase-identity/records.json`;
  relocation pointer: `["relocations"]`.

Neither record has a `prior_candidate` field. This is a separate reconstruction,
not an in-place promotion or a pointer to a renamed historical candidate. Its
probe uses indexmap 2.7.1 / hashbrown 0.15.2, whereas this partial harness uses
indexmap 2.10.0 / hashbrown 0.15.4. Both distinct source bodies are authenticated
and independently replayed. The negative assertion still forbids registering
this partial packet's body path or body hash anywhere for node #115; the exact
separate identity is required for the overlapping range. Arbitrary new overlaps
or substitutions fail.

## Validation and controls

Environment: authorized Boat Linux x86-64 checkout, Python 3.12.3,
rustc 1.95.0 (59807616e 2026-04-14), GNU binutils 2.42.

- `make doctor verify`: passed on base; authenticated target and imported files.
- `make index fde-index`: passed, generated previously absent ignored indices;
  135,313 FDE records. No whole-function census or completion claim follows.
- `python3 -B research/work-items/RE-010-node115-agent-erase-identity/verify.py`:
  passed unchanged, output `[1241, 1141, 1141]`, with 30 existing corruption controls.
- Exact unittest command above after repair: **five tests passed in 108.848 s**.
  It replays each packet with two offline locked builds, retaining the original
  `[1241, 1131, 1141]` and separate identity `[1241, 1141, 1141]` results.
- Both archived bodies are compared afresh against the authenticated target.
  Five non-relocation byte corruptions and all 25 omitted-mask controls are
  checked for each record, preserving the partial record's exact difference set.
- Registration controls reject wrong IDs, bounds, target/source hashes, evidence
  and body paths, source offsets/lengths, and relocation pointers. Location
  controls reject unrelated paths and verify that line/column changes survive
  mapping rather than being erased.
- `git diff --check`: passed.

No original observation, negative result, packet payload, registry or progress
record was changed. The partial candidate remains partial. The identity packet's
helper/body-closure limitations remain unchanged. Full catalogue, suite and
integration validation remain with the coordinator.

## RE-010 #3914 integration replay across checkout paths

The original path-only correction above was insufficient on a fresh checkout
of `c682130303ce0a6772630678dad7fbd6ea008838` with worker patch
`14b4e6ef98dc8181bdaf1c102189ed629023a575`. Both verifier scripts failed with
`ValueError: drift in records.json` after two successful offline builds.
The historical erase results remain separate. Neither the original
`records.json` nor `body.bin` changed in either packet.

### Reproduction

The Linux x86-64 root A was the working checkout. Root B was a separate
physical export of the same tracked verifier, harness, vendored dependencies,
registry and test inputs under `work/i3914review/another-directory/checkout-different-prefix`.
The authenticated #115 artifact was copied there as data. No probe or
captured binary ran. The test used Python 3.12.3 and Rust 1.95.0, with two
Cargo jobs per build. From each source root run

```sh
export CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true
p=research/work-items/RE-010-node115-agent-erase-partial
i=research/work-items/RE-010-node115-agent-erase-identity
python3 -B "$p/verify.py" --write
python3 -B "$i/verify.py" --write
python3 -B -m unittest discover -s tests -p test_l1_shared_agent_erase_partial_115.py -v
python3 -B -m unittest discover -s tests -p test_l1_shared_agent_erase_identity_115.py -v
```

Both scripts print the fresh body digest, differing offsets and comparison
counts. The optional `--write` now saves only scratch files in
`work/agent-erase-replay/{partial,identity}`. The partial report retains
the narrow checkout-prefix mapping described above. The observed source
paths in [replay-links.json](replay-links.json) replace only the root with
`$ROOT`. The test checks every saved field and reconstructs the four raw
build digests using the original bodies and the recorded replacement bytes.

### Measurements

All offsets below are relative to the erase entry. The comparison target
is the unchanged node #115 FDE `0x3be79a0..0x3be7e79`. Both stock builds
within each root and candidate yielded the same raw body. The following
four-byte fields differed from the respective archived source.

| Root and candidate | Relocation offset | Archived bytes | Fresh bytes | Live destination |
| --- | --- | --- | --- | --- |
| A partial | 0x8e | 8eedffff | beeeffff | 0x308d0 RawTable::find |
| B partial | 0x267 | c5d7fdff | d5d7fdff | 0xf540 six seconds |
| B partial | 0x383 | 21d8fdff | 31d8fdff | 0xf6b8 maximum datetime |
| A identity | 0x422 | 6a120000 | 3a0e0000 | 0x1c0d0 IndexMapCore::insert_full |
| B identity | 0x422 | 6a120000 | 3a0e0000 | 0x1c2c0 IndexMapCore::insert_full |

The two partial source hashes differ. The identity source hashes agree
despite changed entry and call destination addresses. These measurements
apply only to the two observed layouts. The verifier calculates live
destinations anew from each rebuilt ELF.

### Checks and limits

* `erase_links.py` pins each published body and report by SHA-256. It
  rebuilds the complete historical report from the archived bytes, the
  authenticated target and the current checks. It independently compares
  both fresh candidates with the target and with their respective archived
  sources, including all ten historically different partial bytes.
* Each original Cargo build runs twice in fresh target directories.
  A diagnostic relink of the first binary uses the same release profile
  via `cargo +1.95.0 rustc --offline --locked --release --manifest-path
  <binary manifest> --target-dir <first> --bin <name> --
  -Clink-arg=-Wl,--emit-relocs`. Partial uses `harness/bin/Cargo.toml`
  and `hl_l1s_agerase_bin`. Identity uses `probe/Cargo.toml` and
  `agent_erase_probe`. Only ordinary builds supply comparison bytes.
* Each diagnostic link retains exactly 25 relocation offsets across the
  1,241-byte body. Its read-only section layout differs from the ordinary
  link. All 1,141 other bytes must still agree. The emitted ELF uses
  PLT32 (4), GOTPCREL (9) and PC32 (2). The original mask descriptions
  41/42 select the same GOT operand sites as 9, with no change to opcode
  bytes or field widths. Section-relative addends are resolved using
  symbol value plus relocation addend plus four for the RIP-relative base.
* Live direct calls and indirect function slots must bind the exact
  compiler-selected mangled name, function address and symbol extent for
  that build. Absolute addresses may differ between layouts. Both stock
  links must agree with the diagnostic symbol. The symbol selected for
  `find` can have a same-size sibling with the same name stem. The
  `insert_full` sibling also shares the stem. Redirecting to either
  sibling fails. GOT imports use the corresponding GLOB_DAT names.
  Both captured and rebuilt PLT calls follow the jump to the
  `_Unwind_Resume` JUMP_SLOT. The other data sites check the entire
  constants and exact Rust source locations, including line and column.
* Regression controls flip every unmasked byte for each archived source,
  reject altered destinations at all 25 fields in both the ordinary and
  diagnostic builds, and retain both packets' mask and target checks.
  The independent identity result stays at 1,141/1,141 non-relocation
  bytes. The partial result stays at 1,131/1,141, with the original ten
  differences. The registry was unchanged.
* The original complete linked ELFs were never archived. Their historical
  linkage cannot be reconstructed from a 1,241-byte slice alone. This check
  authenticates the published slices and proves the live link bindings.
  It does not establish callee-body identity, whole-ELF identity, or runtime
  behavior. The next independent question is the partial candidate's
  remaining 12-byte copy sequence.
