# RE-001 #11391 / #3929: frame-pointer paired builds with a residual holdout

Component: risk / compiler configuration. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline and coordinator/w11: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`.
Only this new packet is changed. No target execution, network, shared edits,
coverage registration, numerical completion credit or gate changes.

## Question and result

Does `-C force-frame-pointers=yes` explain the risk-reader code, including an
uncovered residual body? Holding all other explicit flags and source fixed,
the paired builds reject `yes` for these three callers. `no` produces complete
bodies equal outside emitted relocation fields. The result narrows this flag
for these code-generation contexts; it does not decide LTO or CGU counts.

| Discovery target ELF VA | Target bytes | `no` bytes / relocation-mask equality | `yes` bytes / equality |
|---|---:|---|---|
| `0x4479470` | 277 | 277 / yes | 277 / no |
| `0x446bdd0` | 393 | 393 / yes | 386 / no |
| `0x447c3b0` | 610 | 610 / yes | 606 / no |

All six candidate/target comparisons are raw-unequal. The `no` candidates have
15, 18 and 30 four-byte relocation fields, respectively. Only those object
relocations are masked: PC32, PLT32 or GOTPCREL-family relocations. There are
no opcode, padding, prologue, register or arbitrary displacement masks.
Unequal extents are not truncated or padded. The 277-byte `yes` candidate is a
useful negative control: equal length alone does not pass the comparator.

The new **structural holdout** is `0x447ebf0..0x447ede4` (500 bytes), absent
from `research/byte-windows.json` and `src/` address citations at this snapshot.
It has prior inventory/residual mentions but no located reconstruction or
paired frame-pointer test. Its entire FDE is decoded and saved. It pushes
`rbp` but does not establish `rbp = rsp`; at `0x447eccf` it assigns the prior
call result (`rax`) to `rbp`, then passes that value as an argument at
`0x447ecfe` and stores it at `0x447ed18`. Thus saving `rbp` is not evidence of
retaining it as a frame pointer. This agrees with the discovery prediction.

The holdout was selected after static inspection, before running the build
matrix; it is held out from source tuning and byte matching, **not a blinded
sample**. It has no Rust reconstruction or compiled-byte identity claim here.
Its risk attribution is the earlier risk-bracketed inventory, not a recovered
symbol or source Location. An exploratory direct-E8 scan found no incoming
candidate call; address-taken ownership remains unresolved. Do not use this
holdout to claim complete first-party function recovery.

## Source and scope

`readers.rs` copies the repository's independent MIT reconstruction from
`src/node115-risk-ntl-value-readers/main.rs`, adding only packet-local tests.
`opaque.rs` copies its MIT `opaque/lib.rs` unchanged. Original hashes are in
`inputs.json`; replay records copied source hashes. The source is not inferred
proprietary pseudocode. No new function semantics are proposed here.

The source explicitly contains opaque stand-ins for map lookup, summary,
reporter and predicate boundaries. These are retained as compilation boundaries,
not represented as recovered implementations. Boundary tests exercise only
recovered arithmetic, never infer target lookup behavior from the stand-ins.
The original risk-reader packet establishes caller attribution through the
user-state map, shared fallback, summary call and clearinghouse Location;
its default static verifier was rerun. This packet does not re-award its matches.

Overlap checks included the risk mapped inventory, empty digest-bound seed
catalogue, current byte-window registry, and address searches in `src/` and
`research/work-items/`. Short residuals such as `0x274f2a0` were rejected as
already covered by follow-up packets. This is a new flag test, not a repeat of
the prior panic-recovery packet. Neither reserved target was used. The assigned
coordinator snapshot was used without fetch, pull, reset, merge or lock changes;
no claim is made to have checked a newer remote main.

## Reproduce

From the assigned repository root, with its installed Rust 1.95.0, Python,
pyelftools and Capstone, no arguments or downloads are required:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i11391-w11n23-frame-pointer/replay.py
sha256sum -c research/work-items/RE-001-i11391-w11n23-frame-pointer/MANIFEST.sha256
```

`--write` refreshes this packet's measurements/disassembly only. Intermediate
rlib, object and independent Rust test executable remain in ignored `.scratch/`
inside the packet. No binary in `artifacts/` is executed. There is no Cargo graph
or resolution: rustc compiles the local opaque rlib then the caller object.

Fixed options: edition 2021, O3, checked overflow, one CGU, explicit LTO off,
unwind, x86-64 CPU, PIC, no debuginfo. Only `force-frame-pointers` differs in the
paired builds; both the boundary rlib and caller use the chosen flag. Two builds
per mode must reproduce all selected body bytes and relocation records. Full
commands, tool versions, raw candidate/target bodies, hashes, ELF relocations,
length results and structural predicates are in `measurements.json`; complete
selected disassembly is in `disassembly.tsv`. No linked executable comparison
is claimed. Target ELF VAs and actual FDE extents are read by the hash-bound
existing target reader, not inferred from adjacent start addresses.

## Controls and verification

- Three Rust tests: signed subtraction at both limits and overflowing operands;
  checked unsigned conversion at `i64::MAX`, `2^63` and `u64::MAX`; reserve
  floor, truncation and saturation. These execute independent Rust only.
- Each matching configuration rejects all 8,224 single-bit changes in unmasked
  bytes, plus truncation and extension per function. Both repeated builds run
  these controls. Changes in masked relocations are intentionally not rejected.
- Canonical frame setup is accepted, while a saved general-purpose `rbp` and
  a frame-free prologue are rejected. Two incomplete instruction sequences and
  an interior non-FDE address are rejected; extent corruption changes the hash.
- `make doctor verify`: passed (analysis ready, exact rebuild not ready).
  Final `make verify` also passed: 10,600 manifests / 77,011 entries checked.
- `make reproduce`: passed, because the existing inventory informed selection.
- Packet replay and prior reader verifier: passed; raw logs retained.
- `make catalogue-check`: failed on the existing registry/evidence digest
  disagreement for `research/work-items/RE-007-i3916-risk-tier-by-leverage/records.json`.
  That file is unchanged; no shared repair was attempted.
- `make test catalogue-check` was started, then deliberately stopped when it
  expanded to 3,200 suites. The full suite is **incomplete**, not passing.
  `make catalogue-check` was subsequently run separately.

`repository-checks.log` retains the interrupted suite output. The replay's
structural predicate deliberately recognizes the installed compiler's canonical
setup in the first eight instructions, not every possible x86 frame convention.
Complete disassembly permits independent examination beyond that predicate.

## Inference and remaining gaps

A uniform forced-frame build of these Rust callers is incompatible with the
observed bodies under this controlled experiment. Absence of a frame setup and
the holdout's use of `rbp` as data support that scoped inference. They cannot
prove that every crate was built without forced frames, or rule out per-function
attributes, another source shape, mixed toolchains, or alternative frame rules.

Object-relocation equality does not establish resolved helper identity, data
addresses, panic Locations, vtables, LSDA closure, final linker relaxation or
whole-ELF identity. This experiment retains those gaps and does not close them
through masks. The original sources/packet remain authoritative for their prior
helper evidence. The next useful task is to establish the holdout's address-taken
owner and iterator/callback contracts before independently recovering its body.
