# RE-005 #3929: octet / flag-varint / zero frame

- Component: serialization; worker 4.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Initial checkout: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- Final fast-forward base: `a3b36188d87ce1d2586de20425b261b58850664f`.
- Scope: full FDE `0x58235d0..0x5823744`, 372 bytes, ELF virtual addresses.
  No signing, captured execution, emulation, network operation, or gate change.
- New Rust and evidence are MIT. Primitive comparison types are reused from
  the repository's MIT cross-CGU relocation-placements harness, not inferred
  proprietary source.

## Missing result and overlap check

The mapped serialization inventory listed this function only as a bracketed,
uncompared FDE. Neither the current byte-window registries nor a packet README
claimed it. The adjacent `encode_to_vec` functions and the u64/u32 writers
already have comparisons and are not claimed again. The generated seed catalogue
contains no inferred-address seeds. This increment resolves the bracketed
function's complete wire writes and adds a usable standard-configuration wire
projection to the existing `bincode-fork` crate.

The initial pull failed with `fatal: fetch-pack: invalid index-pack output`;
a subsequent bounded fetch timed out (exit 124, no output). The pre-commit
fetch then succeeded, and a final `git pull --ff-only origin main` advanced
to `a3b36188d87ce1d2586de20425b261b58850664f`. The overlap scan and focused
checks were repeated there. No push or rebase was performed.

## Observations

`target.asm` is the complete 372-byte function, including error cleanup and the
unwind landing pad. `observations.json` records the actual FDE, internal branch
edges, decoded calls, constant bytes, and two FDE-validated incoming calls.

1. Load flag byte at input+1 before allocation; request capacity **3**, alignment
   1. Store the input+0 byte unchanged at output[0], then commit length 1.
2. Test the flag against zero. Nonzero selects the four-byte constant **1** at
   `0x45a05c`; zero selects **0** at `0x459e6c`.
3. Both arms call the existing u32 vector varint encoder `0x5821f30..0x58220d6`
   (422 bytes). Its full-body hash is checked against its existing raw-equal
   evidence. The calls are at `0x582363d` and `0x5823655`.
4. Only result discriminant 8 continues to append the final literal **zero
   octet**. Failure copies the error payload and frees the vector. Success
   returns vector fields with discriminant 8. The trailing reserve branch calls
   `0x5963a10` with additional=1, alignment=1, element-size=1.
5. The allocation, failure, and deallocation slots are actual ELF RELATIVE
   bindings: `0x64df480 -> 0x6355830`, `0x64df498 -> 0x141e264`, and
   `0x64df4a0 -> 0x635de30`. These are boundaries, not newly rebuilt backends.
6. Calls at `0x4e45573` and `0x4e45615` are verified instruction boundaries in
   their complete containing FDE. Each clears EDX immediately before calling,
   consistent with the observed unlimited configuration. The scan considers E8
   candidates throughout `.text` but admits only full-FDE-decoded calls.

Consequently every valid `(octet, bool)` input emits exactly
`[octet, flag_as_0_or_1, 0]`. In particular **250, 251 and 255 remain single raw
first octets**; they are not themselves varint-encoded. For the flag's only two
values the u32 varint is one byte, so the allocation of three bytes suffices.

## Inferences and implementation

`octet_flag_frame` is a descriptive name, not a recovered application type.
The final zero may be a tag or length, but its application meaning is unknown;
this packet does not call it an empty string/vector. The native test accepts
any nonzero raw flag byte; the public Rust API deliberately exposes only valid
`bool` inputs. Whether other raw flag values are reachable is unestablished.

`src/bincode-fork/src/octet_flag_frame.rs` adds `encode(octet, flag)` using the
existing encoder and a real three-byte-capacity `VecWriter`. It preserves the
observed three-write order and exposes only the standard configuration used
by the caller. It does not claim native error layout, exact allocator, OOM
behavior, or arbitrary native configuration compatibility. No new dependency
or crate was added; Cargo.lock is unchanged.

## Compiler comparison and limits

`probe.rs` is a separate safe, independently authored input/layout candidate
using the established primitive comparison library. Two actual rustc 1.95.0
object builds produce identical full **352-byte** function bodies and 11
relocations. The target is **372 bytes**: **extent mismatch, raw equality false**.
`compiled.hex` contains the unchanged compiler section. `comparison.json` keeps
its full digest and every original relocation; no masks, padding, transplanted
bytes, or aligned percentage are used.

The candidate has unresolved allocation/deallocation shim calls and a no-alloc
shim, indirect u32 helper references where the target uses direct calls, and a
specialized reserve helper. Target cleanup/call layout also differs. These are
not merely relocations to normalize away. Backend bodies, unwind metadata,
result ABI, precise caller type and integrated node behavior remain open.
A preliminary external-interface experiment failed to link because its
analysis interfaces were unresolved; it was replaced by this safe object-only
candidate. No successful executable link is claimed for the comparison probe.

## Reproduce and verification

From repository root, with the supplied offline Rust 1.95.0 toolchain,
Python/Capstone/pyelftools, GNU readelf and objdump:

```sh
make doctor verify > work/i3929-worker4/doctor-verify.log 2>&1
make reproduce > work/i3929-worker4/reproduce.log 2>&1
python3 -B research/work-items/RE-005-i3929-serialization-rebuild-octet-flag-frame/replay.py
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=work/i3929-worker4/cargo \
  cargo +1.95.0 test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
```

The replay writes transient builds only below `work/`, compiles serially, and
sets Cargo jobs to 2. `--write` regenerates this packet's original observations
and compiler-body exports; ordinary replay requires exact committed outputs.
The target is parsed only. Only newly authored host Rust checks execute.

- Full target identity, complete FDE/CFG, constants, callers, primitive helper
  digest and allocator relocation bindings pass.
- Eight byte-corruption controls are rejected below the whole-file hash guard.
- Debug and release production builds each pass all **512** octet/valid-flag
  combinations: every byte, length=3, actual capacity=3 and sequential decoding.
- Five compiled implementation mutations fail the same checks: inverted flag,
  wrong first octet, wrong terminator, omitted terminator, wrong preallocation.
- Two object builds reproduce the compiler candidate and its relocation records.
- `make doctor verify`, `make reproduce`, final `make verify`, and the existing
  `bincode-fork` crate tests pass. Full repository suite/catalogue remains the
  coordinator's responsibility under this assignment.

A harness error initially mixed release `panic=abort` libraries with an unwind
check binary; replay now uses matching release panic settings. The final log
contains passing debug and release checks. Tool versions and precise local
check summaries are in `validation.json`; raw replay output is `offline.log`.

No full-scope gate or byte-coverage credit is requested. Next: identify the
caller's real record type and reproduce its allocation/error/unwind compilation
context before claiming this FDE's identity.
