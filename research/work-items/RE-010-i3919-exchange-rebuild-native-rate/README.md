# RE-010 #3919: complete native premium-sample to funding-rate candidate

Component: exchange, with explicit shared collection/helper boundaries.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2` (coordinator/w13).
Independent MIT Rust. Static target parsing only; only authored test programs run.
No gate, registry, existing source, network, or target-execution changes.

## New gap and ownership

Complete owner FDE **`0x44d8590..0x44d8a0f`**, 1,151 bytes, previously had
logical source recovery in `RE-006-node115-funding-rate-source`, but no registered
compiler comparison in this snapshot. That earlier work replaces native maps
with logical BTreeMaps. This packet supplies the missing complete raw-layout Rust
candidate and comparison, including tree/deque sample selection, configuration
singletons and hash/probe paths, and corrupt helper-index handling. It credits
prior numeric semantics; it does not claim their discovery again.

The exact exchange component record and seed status are in `inputs.json`.
The sharded catalogue was inspected for this owner and its deque helper. The
helper already has an exact dependency reconstruction; it remains external here.
Existing source files were not modified because prior packets pin their contents.
Only this new directory is authored. No new crate or Cargo dependency is invented:
`rustc` builds the packet directly with the pinned sysroot and no network.

Two leads were rejected during overlap review: list drop `0x4591e30` already has
249/253 raw-equal bytes and a single relocation; job `0x371d950` also has a Rayon
candidate. Neither is reimplemented or credited in this packet. An exploratory
237-byte list candidate remains transient under ignored work/ only.

## Original evidence and inferred types

All addresses are unrebased ELF VAs. Replay verifies the complete artifact digest,
PT_LOAD mappings, actual `.eh_frame` FDE, full decoded body, a search for incoming direct xrefs,
and outgoing calls. `observations.tsv` is the complete compact instruction record;
`target-facts.json` preserves exact data and relocation bindings. Incoming E8
candidates are accepted only at decoded instruction boundaries inside real FDEs.
No incoming direct call was found in the executable .text scan; relocation
references are recorded separately. Caller closure remains open, rather than
inventing an incoming edge from the source-path attribution.

Observed layout contracts (nominal Rust type names remain inferences):

- Sample map starts at state +0x120. The high-bit-only first word selects a tree;
  null root means absent. Tree node count is u16 at +0x16a, keys at +8 with
  stride 8, values at +0x60 with stride 24, and children at +0x170. Height zero
  stops descent. Both internal-node and leaf matches are handled.
- Other first words select the deque helper. Its low flag bit denotes absence.
  An index at/above logical length returns absence. Physical index is head plus
  logical index with one conditional capacity subtraction; entries have stride
  32 and their sample vector starts at +8. Empty vectors return absence.
- Configuration maps at state +0x90, +0xd8, +0x48 supply baseline, correction
  bound, and multiplier. Count zero avoids lookup; count one compares entry
  key at +8 directly. Larger maps pass two seed words and the key through hash
  then probe, test the returned low flag bit, bounds-check index and read the
  value at entry +16, stride 24. Missing values use 0.0001, state +0x140, 1.0.
- Sequential binary64 summation starts at negative zero. The original unroll
  groups eight additions without reassociation. Signed count conversion,
  finite-only correction/final clamps, second-operand MINSD/MAXSD behavior,
  sign-bit negation and final 0.125 multiplication are preserved.

The candidate requires valid, aligned, readable native storage, bounded lengths,
sorted tree/deque keys, and the established helper return contracts. It does not
validate arbitrary corrupt pointers. Invalid helper indices are tested without
constructing invalid Rust references. Out-of-range deque index means absence;
out-of-range successful config probe enters the bounds helper.

## Helper and compiler comparison

| Native call/data role | Target | Candidate boundary |
| --- | --- | --- |
| Deque search | direct 0x45562e0 | funding_deque_find |
| Config hash | direct 0x47172c0, three sites | funding_hash |
| Config probe | direct 0x3ed2810, three sites | funding_probe |
| Bounds failure | GOT 0x64df620 → 0x1680cbf | funding_bounds |
| Clamp diagnostic | GOT 0x64df6b8 → 0x1680e80 | funding_bad_clamp |
| f64 diagnostic formatter | GOT 0x64e0050 → 0x1688450 | not reproduced |

Full-body comparison and all candidate relocations are in `comparison.json`;
`target.hex` and `compiler.hex` contain the complete original/emitted extents.
The target is 1,151 bytes; the candidate is 1,073 bytes (unequal extents,
raw_equal=false). Its 20 relocations are retained. Two sequential rustc 1.95.0
O3 object builds agree in body and relocations.
No clipping, padding, instruction transplantation, normalization or identity
credit is applied. Helpers use C-unwind contracts; original Rust ABI/linkage,
hash/probe implementations, diagnostic formatting, unwinding, and whole-ELF
identity remain open. Absent floating return contents are unspecified natively;
the candidate returns zero in that unused field. Original eight-way unrolling
and compiler register selection need not match the candidate codegen.

## Replay and controls

From repository root, no required arguments:

```sh
python3 research/work-items/RE-010-i3919-exchange-rebuild-native-rate/replay.py
rustfmt --edition 2021 --check research/work-items/RE-010-i3919-exchange-rebuild-native-rate/{recovery,check}.rs
(cd research/work-items/RE-010-i3919-exchange-rebuild-native-rate && sha256sum -c MANIFEST.sha256)
git diff --check
```

Requires Python 3, pyelftools, Capstone and rustc 1.95.0. Only temporary files
under work/ are created. Optional `--record` regenerates retained observations;
default replay checks them. Builds are sequential (at most one build job).

At each of O0 and O3, 7,560 numeric/layout fixtures plus two corrupt-helper
result controls pass. Numeric fixtures are independently generated from a logical Python reference,
without native-map offsets. Non-NaNs compare bits; NaNs compare classification.
Lengths 0,1,2,7,8,9,15,16,17 cover unroll boundaries. Cases include infinities,
NaNs, subnormals, cancellation, signed zeros, matching/missing singleton and
multi-entry configs, fallback values, wrapped deque positions, tree leaf and
internal matches/descent, missing keys, and empty tree/deque containers.
Helpers are synthetic offline contracts, not executed captured code.

Thirty instruction corruption checks bypass the artifact digest. Six separate literal and three
relocation-binding corruptions must fail their own assertions. Compiled source
mutants alter output scale, tree value stride, ring wrap, finite guards, and the
successful-probe bounds comparison. Two explicit helper-result corruptions
check the different bounds policies.

Retained negative result: the positive-zero summation seed mutant survives the
numeric fixtures. It is run and reported on every replay, not silently removed.
The original negative-zero constant is statically pinned, but these end-to-end
fixtures do not prove sensitivity to the initial sign. During development, the
ring-wrap mutant also survived identical-entry fixtures; distinct nonselected
empty sample vectors and a head at capacity minus one correct that weakness.
The original failed assertions are recorded in `development.txt`.

## Verification and remaining gaps

Exact final commands and outcomes are in `validation.txt` and `offline.log`.
Baseline `make doctor verify` passed. `make reproduce` is required here because
this packet interprets floating literal data. Full suite/catalogue remain
coordinator-owned. Two isolated absolute-path replays use only this packet:
these verify retained bytes/data, candidate rebuilds and tests; they explicitly
report that full ELF authentication is not repeated without the artifact.

This is a complete-function source candidate, not native runtime equivalence.
Tree/deque/hash helper closure, original compiler layout/ABI, floating exception
flags and NaN payloads, panic diagnostics and integration remain unresolved.
No progress gate changes. Next compare the hash/probe calling conventions and
link the complete candidate against validated helpers before integration.
