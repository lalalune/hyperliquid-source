# RE-001 / #11389 / #3929: default float32 visitor rejection

Component: vendored serde / rmp-serde. New MIT packet only; no registration,
coverage credit, shared source edits or acceptance-gate changes.

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## New observation

The complete ELF-VA range **[0x589f6d0, 0x589f74b)** matches the compiled default
`serde_core::de::Visitor::visit_f32` from the independent Rust layout witness.
Unlike the previously investigated bool and f64 functions, this body converts
its incoming scalar with `cvtss2sd` before constructing Unexpected::Float.
It stores error discriminant 4 at output offset 40. The straight-line CFG ends
at `ret`; its actual FDE, CIE pointer and full size are checked against ELF bytes.
The focused caller is the complete FDE at 0x4c23c30. Prior bool/f64 functions
are excluded from this claim.

The coordinator snapshot identity is retained in focused-input.json. Its byte
registry had no overlapping comparison. A focused `git grep` of that reference
found this address in residual/ownership inventories, not a previous match
packet. The current checkout was dirty only with a prior untracked work folder;
it was preserved, with no switch, sync, fetch or cleanup. Base HEAD was
37f3f943eae3fafc370e1c0ef87c3f891385e739.

## Build and binding evidence

Cargo.lock pins the official offline crates and checksums; Cargo.toml specifies
Rust release optimization, ThinLTO and overflow checks. Replay uses rustc 1.95.0
and `RUSTFLAGS='-C save-temps'`. Tool versions are in versions.txt. New harness
source is MIT; dependency source retains its upstream license. This candidate
uses serde 1.0.230 and rmp-serde 1.3.0, not a recovered original Cargo graph.

The complete compiler object has genuine relocations at offsets 36, 58, 80,
92 and 102. All remaining bytes match. Applying the observed target destinations
produces a complete byte match. This is **observed-destination placement**, not
independent prediction of linker placement or full link equivalence.

Replay checks the Expected vtable header, its dynamic formatter pointer,
complete formatter body and `a tuple of size 2` literal. It compares the
invalid-type format descriptor without masking its contents. Unexpected
formatter, Expected Display adapter and rmp custom-error helper have equal
normalized complete bodies and matching FDE sizes; their internal outgoing
relocations remain an explicitly open transitive-closure gap. The operand list,
object bytes, target bytes and full helper comparisons are retained in
result.json and replay-root.log. No captured instructions are executed.

## Offline replay and controls

From the repository root, with the target artifact and locked crates available:

```sh
python3 research/work-items/RE-001-i11389-w13n3-value-f32/replay.py
(cd research/work-items/RE-001-i11389-w13n3-value-f32 && sha256sum -c MANIFEST.sha256)
```

No arguments are required. The replay builds and executes only the independent
Rust harness. It checks positive tuple endpoints, twelve float32 classes
(including signed zero, subnormal/normal boundaries, finite extremes,
infinities, quiet and signaling NaN), their widened float64 error equivalence,
all truncated float32 lengths, invalid tuple lengths and invalid enum index.
These are public-source behavioral tests tied to the observed conversion and
error path, not differential execution of the captured node.

Static controls reject a changed byte at every visitor offset, each changed
relocation destination, and both one-byte boundary shifts. Data equality checks
cover the Expected header, label and format descriptor; changed bytes are unequal.
A wrong vtable slot is rejected. These controls do not establish recursive
formatter closure. Two builds at different absolute paths, with only this
packet and the target ELF in the isolated tree, produced identical reports;
see two-path-check.txt and replay-isolated.log.

`make doctor verify` passed before the work; final checks are in doctor-verify.log.
`make reproduce` results are in reproduce.log. Full unsharded tests were not run,
as instructed. No tooling/shared catalogue changes were made.

## Negative findings and remaining limits

An exploratory serde_json::Value/rmp-serde harness found no new complete visitor
match with cached serde_json 1.0.157; 1.0.150 was unavailable offline. No network
fallback was used. These exploratory outcomes are not equivalence claims.

The Rust tuple is a layout witness. Original tuple field identities, application
ownership, bridge/DEX exclusion, and transitive helper/data binding closure remain
unresolved. Therefore this is a **partial task result**, not satisfaction of the
full assignment's ownership requirement. Shared helper identities are rechecked
only as dependencies of the new float32 body; no additional credit is requested.
Next question: identify the indirect incoming edge to 0x4c23c30 and establish
its application owner before assigning this visitor outside bridge/DEX.
