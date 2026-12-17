# RE-010 #3924: nested display-name wrapper compiler comparison

- Component: action-dispatch; worker 18. Linux x86-64 node #115 only.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Inspected base: `1adeb7f9141e8f00ffc700769619bc631a1c700f` (HEAD and local origin/main).
- New work: independently authored Rust for the complete nested wrapper boundary,
  compiler-produced raw comparison, explicit unresolved call inventory, and
  synthetic boundary checks. No shared source, registry or gate changes.
- Status: static layout/call observations; inferred Rust types and semantic role
  names; **unmatched complete bodies**, not full handler identity.

## Overlap and scope

Consulted `RE-010-display-name-path-115`, `RE-010-node115-display-name-decision`,
`RE-010-node115-display-name-state`, and `RE-010-node115-referral-code-source`.
The earlier packets establish routing, decision order and logical keyed state.
Neither the byte-window registry at this base nor the display-name crate has a
compiler comparison for `0x2392200`. This packet fills that boundary comparison
and partial-output-write gap, without duplicating the map implementation.
The catalogue seed list contains no inferred reference-address seeds. No
unlicensed reference source was read or used. New source is MIT.

## Reproduce

From repository root, on the assigned Boat Linux checkout, with Python 3.12.3,
Capstone 5.0.7, pyelftools, rustc 1.95.0 and GNU binutils 2.42:

```sh
make doctor verify >work/worker18/doctor-verify.log 2>&1
python3 research/work-items/RE-010-i3924-action-dispatch-rebuild-display-wrapper/replay.py
```

The script authenticates the full target first and reads its bytes statically.
It compiles `probe.rs` twice with `--edition=2024 --crate-type=lib --emit=obj
-C opt-level=3 -C panic=abort -C codegen-units=1`. Entire objects must agree.
`candidate.hex` is the unchanged complete STT_FUNC/section extent, without
padding, truncation, byte placement, or normalization. `compiler.txt` retains
objdump output and original ELF RELA entries. There is no new Cargo crate or
dependency graph: this is a standalone boundary probe with unresolved externals.
The test executable links only authored Rust and synthetic helper implementations;
it never links, executes or emulates target instructions. Builds are sequential.

## Observations

Coordinates are linked ELF virtual addresses, not runtime addresses. The
wrapper FDE is `0x2392200..0x2392308` (264 bytes); its caller at `0x2bdc670`
is an actual direct call inside FDE `0x2bdbaa0..0x2bdcb65`. Complete decoding
covers the wrapper and each internal branch lands on an instruction boundary.
`original.tsv` retains only this bounded body. These bounds do not establish
all callers, cold paths or source-level ownership.

The input descriptor supplies a byte length at +16 and data pointer at +8.
Length >=101 writes error word `0x158` at output +16, the original descriptor
pointer at +24, and tag 15 at +0. It does not clone or call the state core.
Zero length supplies dangling pointer 1 and zero capacity/length without an
allocation. For 1..100 it allocates exactly length bytes and copies the input.
The three-word owned descriptor passed to the core is capacity/pointer/length.
The original key pointer is forwarded and the fourth wrapper argument becomes
the core's state argument. Core status `0x1a2` writes **only** outer tag 14;
other statuses copy seven 16-byte chunks (112 bytes) to output +16 and write tag
15. The output gap +1..+15 is not initialized on these paths. The copied core
payload can contain inactive/uninitialized bytes, so the probe uses
`MaybeUninit<u8>` instead of inventing initialized fields.

All four native outgoing calls are accounted for:

| Call site | Original binding | Probe declaration |
| --- | --- | --- |
| `0x239223f` | RELATIVE slot `0x64df480` -> `0x6355830` | `name_allocate` |
| `0x239225a` | GLOB_DAT slot `0x64df508`, symbol `memcpy` | compiler memcpy |
| `0x239228d` | direct `0x2c76380` | `display_core` |
| `0x2392302` | RELATIVE slot `0x64df498` -> `0x141e264` | `name_allocation_failed` |

`comparison.json` includes helper FDE extents/digests for the two relocated
local helpers. Those hashes authenticate callees; they do not recover their
semantics. The source has four GOTPCREL RELA fields, each with addend -4.
They remain unresolved, including the source's indirect core call versus the
original direct call. No relocation is overwritten with target bytes.

## Comparison and controls

Two compiler objects are identical. A third build using the test harness panic
profile produces the same complete function bytes. The full source body is **269 bytes**,
versus **264 bytes** in the target: an extent mismatch with no aligned-byte
percentage. Non-relocation differences include the equivalent unsigned
`<=100` versus `<101` branch, error-tag block placement, shared final tag store,
and a payload-base register. The core call also changes width and encoding.
No raw or normalized identity is claimed.

39 independent instruction facts cover input loads, length/error boundaries,
owned descriptor fields, argument forwarding, call target, result tags and
all seven payload copies. Each fact has a one-byte corruption control with
whole-target/body hash checks deliberately bypassed; all 39 must be rejected.
The full input digest, FDEs, caller edge and all native call bindings are checked
separately. The synthetic harness exercises 412 combinations (length 0..102
and statuses `0x1a2`, `0xe2`, `0xe3`, `0xe4`) plus a `usize::MAX` rejection with
a null data pointer. It checks exact allocation counts/sizes, clone contents,
key/state forwarding, input preservation and every initialized output byte.
The helper status injection isolates wrapper behavior and does **not** pretend
to implement the real core. Allocation failure is checked statically only.

## Verification and remaining gaps

`make doctor verify` passed: analysis_ready=true; exact_rebuild_ready=false;
artifact/signature/import checks and 9,654 existing packet manifests passed.
`replay.py` passed the two-build check, 39 semantic corruptions and one Rust
test containing 413 synthetic vectors. Compact output is in `validation.txt`.
No inventory/literal interpretation was changed; no `make reproduce` was needed.
Full suite/catalogue integration remains assigned to the coordinator.

Freshness limitation: initial `git pull --ff-only origin main` failed with
`fatal: fetch-pack: invalid index-pack output`;
two separate `timeout 45 git fetch origin main` attempts exited 124 with no output.
Thus newer upstream work could not be checked; the overlap claim applies only
to the recorded base. No networking settings were changed and no push was made.

Assumptions: valid descriptors, disjoint aligned writable output, normally
returning helper contracts, and core ownership of the cloned allocation. C-like
pointer signatures are a register-boundary model, not recovered original Rust
source types. State storage ABI, allocator behavior/failure, core helper closure,
unwind behavior, direct-handler path, whole error enum and whole-ELF identity
remain unresolved. Next: recover the native core ABI and real linked helper
closure, then resolve the compiler CFG differences without byte patching.
No acceptance gate or completion credit is requested.
