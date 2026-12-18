# RE-009 / #3910: complete Rust flush-decision recovery

Component: storage, embedded RocksDB dependency. Target: Linux x86-64 hl-node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `1f0f5564caf627047973d7736eff1c40ec380767`. New files only in this packet;
no gates, registered sources, prior evidence or generated files changed.

## Gap and attribution

This adds an independent MIT Rust implementation of the complete flush policy
Update body and tests its composition with the previously recovered estimator.
It does **not** claim a previously unknown function or a new native byte match:
the native RocksDB source-link packet already matches the C++ function exactly.
Its precise existing record is retained in `inputs.json`, alongside the focused
storage component and seed records. The size-estimate packet left this caller
as its next Rust recovery. Searches of storage Rust implementations and packets
found no Rust flush-decision implementation in this snapshot. Prior internal-key
shortening work is not repeated or restored.

`estimator.rs` is an unchanged, hash-pinned MIT copy of the prior size-estimate
packet's independent Rust source. It is a dependency, not new work credited here.
Keeping the necessary source in this packet permits isolated replay without
mutable crate hashes, historical Git objects or machine-specific Cargo paths.
No third-party C++ source was copied. Naming/ownership comes from the exact
native-link record, with the direct estimator call corroborating that attribution.

## Evidence and semantics

Coordinates are original ELF VAs. `target.json` and `target.asm` preserve the
entire **173-byte** function `0x613ba90..0x613bb3d`. Replay authenticates the
full target, indexed FDE at `.eh_frame+0x3717e0`, estimator FDE at
`.eh_frame+0x3700a8`, complete disassembly and internal branch boundaries.
The bounded xref is the call `0x613bafc -> 0x6129b10`; this is not an exhaustive
incoming-call or vtable census. All direct branches are in `comparison.json`.

The policy view reads target size at +8, deviation at +16, alignment byte at
+24, and builder pointer at +32. Builder buffer length is +16; current estimate
+64; utilization +112; bucket count +120; annex byte +128.

- Empty buffer returns zero before size evaluation or estimator invocation.
- Current size includes the annex only with nonzero annex and utilization >0.
  Signed 32-bit truncation, low 16 bits, bit-zero OR and +2 reproduce the
  observed contribution; invalid conversions produce INT_MIN under masked x86
  exceptions. Addition wraps. NaN utilization skips the annex.
- Current size >= target returns immediately. When annex is disabled the low
  return byte is one; when enabled it is the original annex byte still in AL.
  Values 2/255 are corruption controls for the observed machine code, not valid
  C++ bool states or a claim that callers legitimately construct them.
- Zero deviation disables the subsequent check, including alignment mode.
- Otherwise exactly one estimator call forwards the builder, key and value
  pointers unchanged. Nonaligned mode requires **next > target AND current >
  deviation**, both strict unsigned comparisons. Aligned mode instead tests
  **wrapping(next + 5) > target**, irrespective of current-versus-deviation.

`recovered.rs` models the returned low byte, not unspecified upper RAX bits.
Its partial repr(C) views describe observed offsets only; valid initialized,
aligned pointer inputs and masked FP exceptions are preconditions. Source
names, Rust API and type ownership are authored choices. C++ object lifetime,
vtable construction, signaling-NaN exception effects and invalid pointers are
outside this contract. No captured code is executed or emulated.

## Implementation, comparison and controls

No-argument replay from repository root:

```sh
python3 research/work-items/RE-009-i3910-storage-rebuild-flush-decision/replay.py
```

Requires Linux x86-64, rustc 1.95.0 (59807616e, 2026-04-14), Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. Rust is built directly, with no Cargo graph,
network or dependency resolution: edition 2024, opt-level=3, panic=abort,
codegen-units=1, emit=obj. Test builds use opt levels 0/3 and overflow-checks=yes.
Builds run sequentially. Temporary executables are only newly compiled tests.

**Complete comparison remains unmatched: 230 Rust bytes versus 173 target
bytes.** Two independent compiler invocations produce equal bodies and
relocation records. No normalization masks, padding, truncation, coverage or
identity credit. `source.asm` and `comparison.json` retain raw results.

Target has one direct call at offset 108, displacement at 109, resolving to
`0x6129b10`; it has no dynamic relocation entries inside this body. Rust uses
an indirect GOT call with R_X86_64_GOTPCREL relocation at offset 176, addend -4,
to `estimate_after_kv`. That symbol is supplied by the preserved estimator
in composition tests; the comparison object deliberately retains its external
relocation. This is semantic call correspondence, not a linked-address match.
Three R_X86_64_PC32 relocations at offsets 70, 86, 121 (all addend -4) reference
-2147483648.0, 2147483647.0 and 2147483648.0. Those source-only constants and
Rust's saturating conversion strategy are not masked away. Target ENDBR64,
instruction layout, function size and helper implementation remain different.

Six tests per optimization mode cover 6,720 decision combinations, strict
threshold equality, empty buffers, zero deviation, disabled/noncanonical flags,
64-bit and trailer overflow, integer conversion bounds, NaN and infinities,
low-16-bit bucket wrapping and exact field offsets. Separate callback tests
assert zero calls on early exits and exactly one call with unchanged pointers
on the estimator path. Composition tests link the actual recovered estimator;
the callback is only used for the separate observable handoff test.

Eight compiled mutants must fail the unchanged tests (empty check, >=/> size
boundary, zero deviation, deviation equality, next equality, trailer constant,
noncanonical return byte, utilization zero). All 173 one-bit body corruptions
are rejected by equality/digest checks: authentication controls, not 173 semantic
tests. `validation.txt` preserves original test, mutant and raw comparison output.
Expected values derive from static instructions, not differential target runs.

## Verification and limits

`make doctor` passed with analysis_ready=true and exact_rebuild_ready=false.
Baseline `make verify` failed before edits on the existing packet digest mismatch
for `../../../src/node115-base/src/l1_map.rs`. Final verify repeats that failure;
no controls were disabled and no unrelated pinned source was edited. The compact
error is retained in `repository-checks.txt`; verbose logs are under ignored work/.
Full suite/catalogue checks remain coordinator-owned. Inventory/literal analysis
is unchanged; `make reproduce` is not applicable.

The no-argument replay and manifest check pass. Two isolated absolute-root
replays use only this packet and the required target copy; Python independently
compares all packet file digests before/after and across both roots. `path-checks.txt`
records those outcomes. `git diff --check` passes.

This closes a missing Rust policy decision and estimator-handoff candidate,
not the entire block reader, database lookup, SST writer or storage acceptance
scope. No full function identity, ABI integration or whole-ELF claim follows.
The remaining concrete integration question is which builder construction and
flush invocation paths supply these policy fields and preserve the required
nonempty-buffer/current-estimate relationship.
