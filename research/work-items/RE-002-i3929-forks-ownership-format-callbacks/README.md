# RE-002 #3929: Hyper formatting callback dependency ownership

- Component: RR02 private-fork provenance; bounded continuation of chunk-writer ownership.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `c915412ad32793ea5c49cb2bd29c6e88dc8d19f5`. Authored Rust/Python: MIT.
- No gate, registry, catalogue, whole-crate identity or coverage change requested.

## Resolved question

The preceding [chunk-writer packet](../RE-002-i3929-forks-ownership-chunk-writer/README.md)
left two formatting callbacks per Hyper vtable unverified. This packet resolves
both complete callback bodies and their outgoing dependency edges. It distinguishes
shared Rust formatting behavior from the vendor/fork-specific data and append
implementations, rather than attributing identical code from proximity.

| Owner | `write_char` complete FDE | `write_fmt` complete FDE | Vtable ELF VA |
| --- | --- | --- | --- |
| Vendor | `0x2e6cb60..0x2e6cbfd` | `0x2e6cc00..0x2e6cc13` | `0x6457020` |
| Fork | `0x2e85270..0x2e8530d` | `0x2e85310..0x2e85323` | `0x645b7c8` |

Observation: the 157-byte callbacks encode a Rust `char` as one to four UTF-8
bytes, call the corresponding chunk writer, and return success on normal return.
The 19-byte callbacks shuffle arguments, load their respective vtable, and tail
jump through **the same** GOT slot `0x64df6f0` to `0x1680500..0x16806c0`.
Compiler symbol/relocation correspondence identifies that shared dependency as
`core::fmt::write`. The shared 448-byte helper is hashed, but not independently
compared here.

The character callbacks resolve through GOT slots `0x64e89f0` and `0x64e8a30`
to writers `0x2e6dd10` and `0x2e86a10`. Each writer has three freshly parsed
panic Locations in respectively `z_vendor/hyper` and `z_forks/hyper-fork`.
Both vtable headers are null drop, size 20, alignment 1; all three real dynamic
method relocations agree with the compiler's writer/character/format ordering.
The two formatting bodies alone cannot distinguish owners: their data edges can.
This closes these callback relationships without claiming the whole formatter,
writer panic/unwind closure or original fork revision.

## Compiler comparison and controls

`append.rs` reuses the independently authored MIT bounded append model from the
previous packet. `model.rs` retains the three trait methods so the compiler emits
its default character and formatting implementations. No unlicensed inferred
source or captured code is placed into build products. The model's layout has
18 payload bytes, an uninterpreted spare byte, and a counter at offset 19.

Two fresh Rust 1.95.0 shared-library builds yield deterministic callback bytes
and relocation records. For **four full FDEs / 352 bytes**, all **328 non-relocation
bytes** agree. The character body masks only one four-byte GOT relocation at
149. The format body masks a PC-relative data relocation at 9 and GOT relocation
at 15. These are compiler object relocations; there are no extra normalization
masks, padding, byte insertion or instruction rewriting. Original body hex,
disassembly, file offsets, FDE ends, raw differences, hashes and relocation
symbols are in `observations.json`.

A separately compiled semantic negative lowercases ASCII before encoding. Its
character body fails the complete comparison. Its unchanged default format
forwarder remains an intentionally nondiscriminating control: the forwarder
alone cannot establish character semantics. A binary-linkage control produces
a 156-byte character function with a direct call, rejected as an extent mismatch.
The positive shared-library arrangement is an experimental way to reproduce
indirect-call code generation, **not evidence that the node was built as a
shared library** or that these were its production flags.

Controls reject 328 one-bit changes in non-relocation bytes, eight shortened or
extended bodies, four swapped ownership edges, and four corruptions in masked
GOT/vtable displacements. The latter demonstrate that accepting code bytes does
not bypass target dependency checks. Static boundary calculations cover NUL,
ASCII uppercase, 0x7f/0x80, 0x7ff/0x800, the valid scalar values adjacent to the
surrogate range, 0xffff/0x10000 and 0x10ffff. These calculations follow observed
branch thresholds and compare with Python UTF-8; they are not target execution.
Surrogates and values beyond 0x10ffff are outside Rust `char`'s valid ABI domain;
this packet does not invent target behavior for them.

## Replay and verification

From the repository root, offline on Linux with Python 3, pyelftools, Capstone
and `rustc 1.95.0 (59807616e 2026-04-14)`:

```sh
python3 -B research/work-items/RE-002-i3929-forks-ownership-format-callbacks/replay.py
(cd research/work-items/RE-002-i3929-forks-ownership-format-callbacks && sha256sum -c MANIFEST.sha256)
```

No arguments are required. Replay compiles sequentially, never executes either
captured or generated ELFs, writes only under ignored `work/worker47/`, and
checks its deterministic output against the committed observations. It imports
static parsing helpers from the preceding two ownership packets and
`tools/x86_115.py`; it does not use their emulation facilities. Tool versions
and input digests are recorded in JSON. Commands use edition 2021, opt-level=3,
overflow-checks=yes, ThinLTO and save-temps. No Cargo dependency or network is
needed. Target identity and seed catalogue target binding are rechecked.

Repository verification: `make doctor verify` and `make reproduce`, with verbose
logs under `work/worker47/`; compact original output is retained in
`validation.log`. Baseline/final full suite and catalogue remain coordinator-owned.

Exploratory single-crate executable probes produced a 156-byte direct call;
a separate-crate probe produced a 188-byte body with four call sites. Neither
is credited as a match. The shared-library probe provided the complete positive
comparison. The first scripted executable control failed to link because an
exported `main` conflicted with Rust's entrypoint; conditional export fixes that
harness error. Failed approaches were not silently treated as positive evidence.

## Limits and next question

Selection inspected latest main `59fce5398` after a fresh `git fetch origin main`,
packet names, the ThinLTO census, seed records,
and existing READMEs for all four callback addresses. Prior packets are unchanged.
This is bounded dependency ownership and full-function compiler evidence; it does
not establish a unique Hyper version or patch set, original build flags, complete
crate ownership, all incoming xrefs, unwind equivalence, or whole-node identity.
The xrefs here are complete outgoing references for these four decoded FDEs plus
the three slots of each selected vtable, not a global callback-use census.
Next: independently compare the shared core formatter and its data dependencies,
or select a genuinely version-sensitive Hyper function beyond this default-trait
behavior.
