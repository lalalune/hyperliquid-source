# RE-009 #3910: reusable block-builder reset cycle in Rust

Component: storage, embedded RocksDB dependency behavior. Target: Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2` (coordinator w13).
Independent MIT source: `candidate.rs`. This packet changes no shared sources,
registries, previous evidence or gates. It claims bounded semantic recovery,
not native ABI or compiled identity.

## Gap and scope

The existing Rust restart encoder consumes itself at finish and supplies no
reset/buffer-swap cycle. The broad RE-001-block-builder-115 packet documents
reset in prose/Python; the RE-009 restart-encode and hash-annex packets supply
other operations. This increment supplies an independently authored Rust
reset and swap cycle plus a compiler-produced comparison. It does not count
the previously documented reset address or helper as a newly discovered body.
The earlier size-estimate increment is not repeated or restored.

Overlap review also excluded the already matched point reader, existing index
encoders, and registered residual functions. The actual source has no external
crate dependencies and is new, so no prior manifest-bound source is modified.
`focused-inputs.json` retains only the storage component and empty #115 seed
records used. Function bounds and helper bindings are revalidated directly
against the target; historical git objects and mutable full registries are
not replay inputs.

## Original evidence

Coordinates are ELF virtual addresses. `observations.json` contains original
complete `.eh_frame` FDE extents, section-relative FDE offsets, body SHA-256
values and every decoded control transfer. `target.asm` retains only the three
small complete bodies (217 bytes total); Capstone consumes every byte and
checks internal direct branch destinations. No target instructions are run
or emulated. GNU objdump independently supplied the initial inspection.

- `0x6129f60..0x612a000`, 160 bytes: clears buffer length +0x10 and its
  leading NUL; restart vector begin/end are +0x28/+0x30. An empty vector calls
  growth helper `0x6129d90` with count one; a nonempty vector is truncated to
  one element **without overwriting its value**. Stores set estimate +0x40
  to 8, counter +0x48 and finished +0x4c to zero, and key length +0x58 plus
  its leading NUL to zero.
- At `0x6129faf`, a zero enable byte +0x80 skips annex reset. Otherwise
  `comisd xmm1,xmm0` at `0x6129fc1` and `jbe` at `0x6129fc5` skip it for
  nonpositive or unordered increments. Positive subnormal values and positive
  infinity enter; signed zeros, negative values and NaNs skip. Noncanonical
  nonzero enable bytes enter when the increment is positive. This is more
  precise than the broad packet's summary of the enable condition.
- `0x612ce10..0x612ce2f`, 31 bytes: annex reset itself unconditionally writes
  +0.0 accumulator, enable byte 1, and vector end=begin; the increment is
  unchanged. The conditional belongs to its caller.
- `0x612a000..0x612a01a`, 26 bytes: first invokes C++ string swap at
  `0x63f11d0`, then tail-jumps to reset at `0x6129f60`. Replay resolves
  the swap symbol through the PLT relocation, independent of objdump labels.
  Reset thus clears the buffer received from the destination, retaining the
  completed block in the destination. This is the bounded incoming reset
  xref, not an exhaustive whole-node caller census.

## Implementation and comparison

The Rust state exposes fields to test boundary/corruption states without
pretending to recover a C++ class ABI. `resize(1,0)` preserves an existing
first offset and repairs an empty restart vector. `swap_and_reset` transfers
buffer ownership before reset, permitting capacity reuse. Configuration bytes
and floating-point increment bits are preserved. Tests explicitly use a
nonzero first restart, noncanonical flags and NaNs; these are storage-state
boundary controls, not claims that normal constructors generate those states.

`comparison.json` retains all compiler-produced body bytes, complete symbol
extents, relocations (offset, type, addend, exact symbol), and target hashes.
No displacement is masked or patched, and unequal extents are not aligned or
credited. The Rust Vec implementation calls Rust growth machinery rather than
the target's C++ vector growth; buffer swap is inlined Rust ownership transfer
rather than C++ string swap. Call-target and layout gaps therefore remain
explicit even where the state transition agrees. No dependency identity or
first-party ownership credit is requested.

## Replay and controls

From repository root, no arguments required:

```sh
python3 research/work-items/RE-009-i3910-storage-rebuild-reset-cycle/replay.py
```

Requirements: Linux x86-64, rustc 1.95.0, Python with pyelftools 0.33 and
Capstone 5.0.7, and authenticated `artifacts/node/115/hl-node`. No Cargo packages,
network, services or captured execution are used. The replay uses a temporary
build directory, reads its packet relative to `__file__`, authenticates the
manifest, and writes no tracked file. Build options are edition 2021,
opt-level 3, overflow-checks=yes, codegen-units=1, emit=obj. Tests run separately
at opt-level 0 and 3 with overflow checks enabled. Public stable symbol names
are explicit source attributes; no machine-specific path is a proof input.

Three tests per profile cover 220 reset combinations, each reset twice,
five two-cycle swaps, direct unconditional annex reset, preserved allocation
capacity and buffer ownership. Ten compiled mutants alter the first restart,
empty restart repair, positive/NaN predicate, disabled/noncanonical flags,
counter, estimate, hash clearing or swap order; every mutant must compile and
fail. Static full-body authentication rejects one bit flip at each of 217 byte
positions; it is an authentication control, not 217 semantic test cases.

`initial-negative.log` preserves two failed first comparisons: the initial
selector assumed legacy Rust symbol spelling; forcing legacy spelling was
rejected by stable rustc. Explicit exported source symbols fixed the selector
without enabling unstable compiler features. `validation.txt` retains the
successful replay and the complete-extent negative comparison.

Doctor and verify passed before edits (10,800 manifests / 79,023 entries,
one grandfathered row). Final focused replay, two isolated absolute-root
replays, manifest and diff checks are recorded in validation.txt. Full suite
and catalogue remain coordinator-owned. No inventory/literal interpretation
changed, so make reproduce is not applicable.

## Remaining gaps

This is an independent semantic lifecycle candidate, not an integrated storage
API or a raw-equal native Rust function. C++ string terminating NUL storage,
allocator/exception paths, complete vector-growth helper, FPU exception flags
(including signaling NaNs), native layouts, indirect caller closure and SST
lookup integration are not recovered. Source tests do not execute the captured
binary and are not runtime differential proof. All identity gates remain
unchanged. Next: integrate the cycle with the validated writer/annex state
without mutating previously pinned source or losing these edge conditions.
