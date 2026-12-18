# RE-001 #11362 / #3929: named-map slice equality, node #115

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope: new complete leaf `0x2941740..0x29417b7` in the multi-function
comparison family rooted at `0x293a3a0`. All addresses are ELF virtual addresses.
This is equality dispatch, not evidence of an action execution handler.
Only this packet changes. No registry update, ownership move, gate or coverage credit.

## Result

The independently authored slice entry in `candidate.rs` reproduces the complete
119-byte native leaf outside two checked relocation fields. All 111 bytes outside
those fields match. Both fields are checked separately, including ELF import
identity; they are never patched with target bytes. The latest owner snapshot calls
this leaf action-wire solely because its one caller is action-wire, and calls that
caller action-wire solely because of its two callers. This does not prove either
original source identity. Treat these as equality helpers with unresolved type/source
ownership, not recovered exchange execution handlers.

The copied local MIT L1Map model supplies a compilable comparator dependency. It is
not new recovery and is not equivalent here: its compiled body is 828 bytes versus
the target helper's 425 bytes. The leaf match establishes its control flow and ABI
conditional on the external comparator contract; it does not close helper behavior.

## Observations

- The FDE exactly bounds `0x2941740..0x29417b7`; all instructions decode and are
  reachable in the leaf CFG. It returns false on different slice lengths, true
  on two empty slices, then visits records in order with a 56-byte stride.
- At each record it compares the u64 at +16, then uses pointers at +8 as `bcmp`
  arguments with that length. A nonzero result returns false. It then calls
  `0x2e3b250` with both record pointers advanced by 24. A false result returns
  false; otherwise the loop continues. The capacity-sized word at +0 is ignored.
- The RIP-relative load at +0x26 resolves to `0x64df9f8`, whose dynamic relocation
  is GLOB_DAT for `bcmp`. The call at +0x51 resolves to `0x2e3b250`, the separately
  registered foundation L1Map comparator with 48-byte entries.
- The sole boundary-validated direct call/jump reference is the tail jump at
  `0x293a782`. Its parent passes pointer/length pairs from +0x60/+0x68 after
  earlier string and map comparisons. `caller.asm` preserves this branch.
- The parent's direct references are `0x2937d27` in `0x2937a80` and `0x293c266`
  in `0x293c160`. Focused registry records label those roots VoteGlobalAction::eq
  and ValidatorL1VoteAction::eq. Their exact target extents/hashes are rechecked;
  their source implementations and labels are not independently re-proved here.
- Scanning covers rel32 call/jump instructions validated against FDE instruction
  boundaries. It does not exhaust indirect calls, data references or absent-FDE code.

## Inferences and limits

A `{String, 32-byte map}` record explains the layout and comparison order.
`Named`, `u64` and `[u64; 5]` are layout models, not recovered names/key/value types.
The local MIT ordering model's `OutcomeDeployOperation::RegisterQuestionFromTemplate`
contains a vector of `TemplateInstance` (String plus L1Map<String, String>), so it is
an attractive type lead for this branch. This packet does not elevate that lead to
identity: the parent's complete type/layout mapping and switch table need a separate
comparison. There is no new panic Location or derive-name string in this leaf.
The existing named-map record equality packet at `0x283c9b0` is context only; it is
not repeated, changed or credited. The new target was unregistered in the selected
owner table and no prior dedicated recovery was found in the inspected packet sources.

No whole-node, exception metadata, external-helper, original type-layout or behavior
identity claim is made. Target code was never executed. Rust tests exercise only the
source model; their success alone is not target behavioral equivalence. Original
map comparator ABI/semantics beyond this call interface remain an integration gap.

## Reproduce

From repository root, no arguments:

```
python3 research/work-items/RE-001-i11362-w13n15-named-map-slice/replay.py
```

Requires the authenticated artifact, Python with pyelftools and Capstone 5.0.7,
rustc 1.95.0 (`59807616e`), and GNU objdump. No Cargo dependencies, network,
historical Git objects, machine-specific toolchain paths or mutable full registry
hashes are required. The replay finds its containing repository from its own path.
Only target bytes are read; temporary compiler products and a source-built test
executable are created and removed. Build: Rust edition 2024, binary object,
`--emit=obj -C opt-level=3 -C panic=abort`. Two object builds must be identical.
Tests use `--test -C opt-level=3`. `offline.log` retains the raw object body,
relocations, comparison and test output.

Controls: every one of the 111 nonrelocation bytes is individually corrupted and
rejected; truncation is rejected; mutations of both target relocation destinations
are rejected. Rust checks layout offsets and 2,752 positive/negative cases covering
empty and unequal slices, first/middle/last differences, string lengths/content,
empty and nonempty small/large maps, map lengths and last-value differences. Tests
use valid Rust values; malformed pointers are not executed.

`owners.json`, `registry-subset.json`, `caller-records.json` and `extents.json`
pin only the focused records used. Source attribution/base commit are recorded in
`provenance.json`; the reused MIT model is embedded, so the original source file is
not a replay dependency. The snapshot records preserve historical claims without
requiring the mutable shared owner table to remain unchanged.

Validation: make doctor, make verify, make reproduce, focused replay and source
boundary/corruption controls. Doctor reports Ghidra unavailable; all work uses
binutils, Capstone and pyelftools. No full test suite was run (coordinator owns its
shards). Two isolated absolute-path replays and manifest/diff checks are recorded
in `validation.log`. No shared files were edited.

Next bounded question: independently match the complete parent enum comparison and
its switch/type layouts before assigning TemplateInstance or OutcomeDeployOperation
identity. Keep the present caller-derived owner at lead strength until then.
