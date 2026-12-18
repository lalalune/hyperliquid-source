# RE-010 #3920: complete short-name validator compiler recovery

Component: dex-registry. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust, static target inspection only. Source base is recorded in
`focused-inputs.json`. No existing source, registry or gate is changed.

## New increment and ownership

The clearinghouses-identity packet explicitly leaves `0x446ab10` unattempted.
The creation-names and ownership-name-error-data packets establish its behavior
and error routing. This packet reuses those observations and adds the missing
complete compiler comparison, not a new discovery of the validator semantics.
The focused component record identifies risk/assets dependencies and the three
registered dex-registry implementation paths. All registries were screened for
overlap with this extent; none was registered at the recorded base. There are
no inferred seed candidates. Existing registered source files are not modified;
the candidate is independent and has only Rust sysroot dependencies.

## Original observations

Coordinates are linked ELF VAs; `observations.json` retains exact file offsets,
body bytes, FDE/CIE records, caller instruction, dynamic relocation and literals.
`target.asm` decodes the complete FDE `0x446ab10..0x446ad57` (583 bytes), including
the UTF-8 loop. All conditional/unconditional branch destinations lie inside
that FDE; its boundaries come from the actual unwind record, not a start gap.
The registration caller at `0x446a224` calls GOT `0x64e5fe8`, whose RELATIVE
addend is this validator. Prior caller evidence maps returned 0/1/2 to the name
error constructor and 3 to continuation.

The input is a valid UTF-8 string slice. Length is **bytes**, admitted from 2
through 4 inclusive. Fourteen ordered direct calls to `0x43cd5b0` test the
fragments nyse, cme, hl, hyp, hkex, lse, krx, sgx, cboe, ice, usd, eth, btc, sol.
A match returns 1 before the character loop. Otherwise every decoded character
must be ASCII lowercase: failure returns 2, complete traversal returns 3.
Length failure returns 0 before any helper call. Invalid UTF-8 is excluded by
the input contract; no invalid Rust string is constructed to test it.

## Compiler comparison

`candidate.rs` implements the complete validator, and `search.rs` supplies the
explicit non-inlined substring boundary using standard Rust. `harness.rs`
executes only authored code. No assembly, target-byte initializer or binary
transplant is used. Two fresh object compilations must be identical.

With rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level=3,
overflow-checks=yes, codegen-units=1, crate-type=lib and emit=obj:

- Complete source and target extents: **583 bytes each**.
- Raw equal: **471 bytes**. Actual relocation fields: **28 × 4 = 112 bytes**.
- Differences outside those fields: **zero**.
- Fourteen relocations bind the fragment strings; fourteen bind the same
  `search::contains` boundary at target `0x43cd5b0`.

`comparison.json` retains the complete raw compiler body, hashes, real ELF
relocation kinds/addends/symbols and observed target destinations. The replay
checks literal contents in the object and target, not only masked operands.
Applying those observed bindings makes all 583 bytes equal. This is explicitly
**relocation-qualified**, not raw object equality or independent link-layout
prediction: destination addresses are read from the target relocation fields.
It is one matching selected function, not a component denominator. The helper
body, its underlying sysroot callees, allocator/panic behavior, final link
layout and whole-ELF identity remain outside this comparison.

## Reproduce and controls

From repository root, without required arguments, offline:

```
python3 -B research/work-items/RE-010-i3920-dex-registry-rebuild-short-name/replay.py
```

Requires Python 3, pyelftools, Capstone, and rustc 1.95.0. The script authenticates
its manifest and whole artifact, checks the actual FDE bytes and CFG, binds the
caller relocation, builds only authored Rust sequentially, and uses ignored
`work/` for scratch output. No historical git object, Cargo registry, machine
specific Cargo path, captured execution or emulation is required.

Each of debug and optimized builds passes 1,133,860 cases. Tests cover every Unicode scalar as a standalone valid
string (UTF-8 widths 1/2/3/4), all ASCII pairs, all reserved-fragment ASCII
substitutions, accepted/rejected length edges, embedded NUL, and mixed-case or
punctuation inputs containing reserved fragments. The independent oracle uses
byte containment and byte classification; it does not use Rust's char iterator.
Five semantic mutants alter either length edge, reserved return status, the
last reserved fragment, or ASCII-only character acceptance; each must fail.
Every byte of the relocation-qualified body is separately corrupted and rejected
against the authenticated target. These integrity controls are not target
behavior execution. `offline.log` records actual counts and outcomes.

Repository checks: `make doctor verify` and `make reproduce` (logs under
`work/w38/`); full-suite/catalogue staging remains with the coordinator.
Two isolated absolute-root replays copy only this packet and the target artifact.
All controls stay enabled. Tool versions and exact validation outcomes are
retained in `checks.log`.

## Limits and negative results

A first draft combined `no_mangle` with `forbid(unsafe_code)` and failed the
compiler's exported-symbol lint. The unnecessary symbol override was removed;
comparison finds the ordinary mangled function symbol. No failed build is
credited. The first extraction treated a section-symbol helper relocation as a
data relocation and stopped; handling the actual ELF symbol kind fixed that
extraction, with no evidence/control bypass.

No claim is made about disabled-record persistence, validator authorization,
action integration, error-message ownership or complete node equivalence. No
gate requested. Next: establish the substring helper's complete compiler and
callee closure before claiming identity beyond this validator boundary.
