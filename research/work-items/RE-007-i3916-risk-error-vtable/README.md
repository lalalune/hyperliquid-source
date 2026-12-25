# RE-007 #3916: the Result::unwrap Debug vtable of the shared Error at 0x6479d10, compared with a rebuilt one

- Component: `risk`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for the four vtable words, both RELATIVE relocations, both slot bodies outside their
  relocation fields, the 2-byte format template and the forwarder tail call listed below. Inference for the
  source shape (`Result<_, Error>::unwrap` with `impl Debug for Error { write!(f, "{self}") }`).
  Registers 1 `.data.rel.ro` data window (32 bytes) in `research/data-windows/fp-risk-error-vtable.json`.
  No code window, no gate change.

## Question

[RE-007-i3916-risk-vtables](../RE-007-i3916-risk-vtables/README.md) left 0x6479d10 unpaired: a vtable read only by the
risk window 0x3d4e560 (spot fee and rebate pools), with drop slot 0x3d57b80, size 112, align 16 and method 0x46ef6d0.
Can rustc emit the same vtable from source?

## Result

Yes. [crate/](crate/src/lib.rs) is the shared `Error` model of
[RE-001-i3925-vaults-error-drop](../RE-001-i3925-vaults-error-drop/README.md) (same `tags.rs` variants, same
address-taking `io_drop`, same vendored Cargo.lock) with `repr(align(16))` added, a `Debug` impl that writes
`{self}`, a stand-in `Display`, and one `unwrap_error(Result<u64, Error>) -> u64` that calls `unwrap()`.
[vt.py](vt.py) compares the rebuilt vtable and both of its slots with #115 ([offline.log](offline.log)):

| Item | #115 | Rebuilt | Equal |
| --- | --- | --- | --- |
| vtable words | `[R, 112, 16, R]`, RELATIVE at +0 -> 0x3d57b80 and +24 -> 0x46ef6d0 | `[R, 112, 16, R]`, R_X86_64_64 at +0 and +24 | 32/32 bytes, same relocated words |
| +0 `drop_in_place::<Error>` | 0x3d57b80, 842 B | 842 B, 16 relocation fields | 778/778 outside relocations (788/842 raw); #115 rip-relative fields at the same 16 offsets |
| +24 `<Error as Debug>::fmt` | 0x46ef6d0, 58 B | 58 B, 3 relocation fields | 46/46 outside relocations (46/58 raw); same 3 offsets |

The three fields of the `fmt` slot resolve to `<&Error as Display>::fmt` (#115 0x46dd810, which loads the inner
reference and tail-calls through the GOT to 0x46ef710, the `Display` of the shared Error, registered under action-wire),
the 2-byte format template `c0 00` (equal at 0x43b857), and `core::fmt::write` through the GOT (0x64df6f0).

The only reader of 0x6479d10 in the FDE graph of
[RE-001-node115-fde-component-ownership](../RE-001-node115-fde-component-ownership/README.md) is 0x3d4e560, a
registered `risk` window. By the reader rule of RE-007-i3916-risk-vtables (rustc emits a vtable in every codegen unit
that coerces), the vtable is risk data. #115 holds six more vtables with the same size, align and fmt slot and other
drop copies (0x642d708, 0x644dd18, 0x64780f8, 0x6484140, 0x648c5f8, 0x64aae40). They have other readers and are not
registered here.

## Finding about an existing label (not changed here)

`node115-i3917-bridge-b25-46ef6d0` (bridge) is labelled `<T as fmt::Display>::fmt forwarding to Debug`. In #115 the
function is the Debug slot of this vtable, and its callee forwards to the Display of the Error (0x46ef710): it is
`<Error as Debug>::fmt` forwarding to `Display`. Both directions compile to the same 58 bytes outside relocation
fields, so the byte comparison of that window holds; only the direction in its label is wrong.

## Controls

- `align8` feature (no `repr(align(16))`): the vtable align word is 8 and the pair is refused (same log).
  The drop and fmt bodies do not change with the alignment.
- `tests/test_risk_i3916_error_vtable_115.py` also refuses a changed size word, a flipped fmt byte and a missing
  vtable relocation, and replays `offline.log`.
- Two clean builds give the same `ours.json` ([rebuild.log](rebuild.log)). Built with rustc 1.95.0, ThinLTO,
  `codegen-units=16`, opt-level 3, overflow checks, from vendored crates (`--offline --locked`).
  The captured binary is read as data and never run.

## Unknowns

- The names and payloads of most `Error` variants (inherited from the RE-005 / RE-001-i3925 model).
- The real `Display` body is not compared here (0x46ef710 is registered by action-wire).

## Reproduce

    python3 research/work-items/RE-007-i3916-risk-error-vtable/vt.py --build
    python3 research/work-items/RE-007-i3916-risk-error-vtable/vt.py
    python3 tests/test_risk_i3916_error_vtable_115.py

`--build` runs two clean cargo builds (default and `align8`) and rewrites `ours.json`; the plain run prints the body of
`offline.log`.
