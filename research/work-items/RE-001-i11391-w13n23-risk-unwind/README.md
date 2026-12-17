# RE-001 #11391 / #3929: margin snapshot conversion unwind discriminator

Component: risk. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New independent MIT Rust and offline evidence only; no shared changes or credit.

## Result and scope

The previously unregistered complete function at ELF VA
`0x3896d80..0x3896ebb` has an unwind cleanup landing pad covering both opaque
conversion calls. A controlled `panic=unwind` / `panic=abort` pair reproduces
that **distinction**, but neither independently authored wrapper matches the
complete target function. This narrows the local panic/code-generation model;
it does not recover the original profile or establish whole-crate flags.

| Fixed source, rustc 1.95.0, opt 3 | Calibration body | Conversion body | Conversion raw match | Resume relocation |
| --- | ---: | ---: | --- | --- |
| panic=unwind | 92 bytes | 225 bytes | No: target is 315 bytes | Present |
| panic=abort | 60 bytes | 214 bytes | No: target is 315 bytes | Absent |

The source, compiler, CPU, optimization, overflow and CGU options are identical
within the pair. Each build is repeated and all emitted text sections and their
relocations are compared, including the unwind candidate's 62-byte drop helper.
No byte normalization, transplanted instructions, source-body truncation or
relocation placement is used. There is no complete recovered function here.

The calibration is a synthetic independent owned-Vec/opaque-call/drop example;
it is **not target code or a target byte match**. It defines the panic-mode
hypothesis. The conversion is the uncovered holdout for that configuration
prediction. Its source was authored from observed layout/ownership operations,
so this is not a blind source-recovery holdout. There was one source recipe and
no source tuning after observing the paired holdout results. Initial exploratory
builds used rustc's default crate name `probe`; the final reproducible recipe
fixes `--crate-name=risk_probe`. The bodies retained in observations are final.

## Target observations

`observations.json` retains complete target and candidate instructions/bytes,
all candidate text relocations, flags, tool versions, LSDA bytes and checked
edges. All coordinates are original ELF VAs; FDE range comes from `.eh_frame`.

- LSDA `0x2cdc24`, bytes `ffff010b711eec01008f01ac010000`, contains call-site
  records `[113,30,236,0]` and `[143,172,0,0]`. Thus offsets 113..143 have the
  cleanup landing pad at offset 236, `0x3896e6c`, with action zero.
- Calls at `0x3896dfb` and `0x3896e0a` select `0x3db1790` and `0x3cc5bd0`.
  Both lie in that protected interval. Cleanup tests allocation capacities,
  releases the tier buffer and description when allocated, and resumes at
  `0x3896e7e` or `0x3896eb6`.
- Both resume calls select PLT `0x63f0a50`. Its RIP-relative slot is
  `0x64ee178`; `.rela.plt` resolves that slot to `_Unwind_Resume`. This is
  independently verified, not inferred from an objdump nearest-symbol label.
- On success, the input description's three words are transferred to output,
  the 32-byte helper result goes to output +24, metadata to +56, and the
  24-byte-row input buffer is released. The observed temporary iterator state
  is nine words. The named fields in `probe.rs` are hypotheses for these words.
- Margin reader call `0x38b66b4` uses GOT `0x64e4ce8`, whose RELATIVE relocation
  points to the conversion. This connects the window to the existing margin
  snapshot evidence, rather than assigning risk ownership by address proximity.

Prior semantic attribution is from
`RE-007-node115-margin-table-snapshot-load` and
`RE-007-i3916-risk-margin-reader`; their findings are not claimed again. This
packet adds the explicit LSDA/PLT check and discriminating paired builds.

## Selection and dependencies

Working HEAD was `14a7c2db86fb8234b34a66299984c18f3b8fd3cc`. An unrelated untracked
prior packet made the checkout dirty, so the branch was retained and that packet
was not changed. The supplied coordinator reference was also inspected:
`2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`. No fetch or pull was performed.
Both snapshots' root window registry and all JSON shards had no overlapping
comparison for the selected interval. Coordinator README searches showed only
the existing semantic/reader evidence. The focused inventory row is preserved
in `focused-inputs.json`; the historical inventory alone was not treated as
proof of current coverage. No prior worker target or reserved file was edited.

Only new files in this packet are dependencies of its Rust build. No registered
source or manifest was modified. Dependencies are the installed Rust 1.95.0
standard library, Python, pyelftools and Capstone; their versions are recorded.
No Cargo dependency graph, external downloaded source or historical Git object
is required. The full authenticated target is read statically on every replay.

## Reproduce and controls

From repository root, with the installed tools, no required arguments:

```sh
python3 -B research/work-items/RE-001-i11391-w13n23-risk-unwind/replay.py
(cd research/work-items/RE-001-i11391-w13n23-risk-unwind && sha256sum -c MANIFEST.sha256)
```

Replay rebuilds both variants twice in private temporary directories inside
this packet and removes them. It executes only newly compiled Rust tests;
no captured target execution or emulation occurs. Observations are checked,
never regenerated by normal replay. Exact rustc flags are in `replay.py` and
`observations.json`; this is an object-code experiment, not an LTO/linked-node
experiment. The independently authored test helper implementations are mocks,
not reconstructed collectors or maps.

One Rust test covers 24 ownership scenarios: lengths 0, 1, 2, 20, 21, 64, 65,
1024, crossed with success, collector panic and builder panic. It checks
layout sizes, iterator-state words, metadata and name preservation, and uses
an instrumented System allocator to check release of both input buffers and
the intermediate rows. A leaked-tier mutation must fail the same test, with
exit 101. These are conditional wrapper/ABI tests, not target execution tests.
Valid owned allocations are a precondition; invalid pointers are not supplied.

The strict comparator has an identity positive control and rejects a mutation
at each of the 315 target-byte positions, truncation and extension. The LSDA
parser/check rejects all 120 single-bit LSDA mutations **without invoking the
artifact digest guard**. These are evidence-corruption controls.

For path independence, two isolated absolute roots were created inside a
private temporary directory, one with a short prefix and one with a long
prefix. Each contained only `replay.py`, `probe.rs`, `tests.rs`,
`observations.json` at `research/work-items/<this-packet>/`, plus a copy of the
authenticated target at `artifacts/node/115/hl-node`. Replay was invoked with
that root as cwd. The roots were deleted after success. Both logs are retained;
no shared sources, registries, earlier packets or Git objects were available.

## Validation and limits

`make doctor verify` and `make reproduce` passed; logs are retained. The root
replay, two isolated-root replays, manifest verification and staged
`git diff --check` were run. Full unsharded tests and catalogue regeneration
were not run; no shared code, registry or generated catalogue changed.

The target has inline cleanup and uses deallocator argument zero; the candidate
uses published Rust deallocation alignment arguments and an out-of-line drop
helper. The target's two helper calls are direct, while the candidate's extern
Rust declarations produce GOT calls. Register allocation, stack layout, helper
visibility, allocator binding and actual iterator types remain unresolved.
The helper names, Rust signatures and opaque map representation are hypotheses.
The mocks validate transfer/drop behavior only, not sorting, deduplication,
allocation equivalence, economic semantics or original error behavior.

A target built from mixed panic strategies is not excluded. This local evidence
rejects an abort-only lowering of this wrapper model; it does not prove a
workspace-wide panic setting. Both full bodies remain unmatched. No identity,
coverage, milestone or numerical completion credit is requested. Next question:
can independently recovered helper contracts and allocator binding reproduce
the conversion's direct calls and inline cleanup without changing its behavior?
