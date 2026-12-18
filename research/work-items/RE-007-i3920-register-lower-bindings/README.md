# RE-007 #3920: bind the lower register caller's ten relocation fields

Component `dex-registry`, lower slice only. Linux x86-64 Node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `5911693fe0`. Coordinates below are ELF virtual addresses.
New code is MIT; the Rust projection reuses the repository's MIT
`RE-007-node115-dex-registry-register-generic/{main,ext}.rs`.

## Bounded result

The existing `0x2c36770..0x2c36937` register comparison masked ten four-byte
operands without binding their destinations. This packet reproduces its
unchanged 455-byte object body with two fresh Cargo target directories and
checks all ten compiler RELA records and their target destinations. It builds
only the lower state's generic instance. There are **zero new windows** and
no progress-gate changes. The interval has exactly one registered owner both
before and after verification.

All 415 non-relocation bytes are equal; all 40 relocation bytes are zero in
the compiled object. Raw equality is 415/455. No source bytes are placed,
patched, or obtained from the captured body. `comparison.json` preserves
the complete raw difference offsets, compiler symbols and destination map.

| Offset | Compiler reference | Exact target binding |
| --- | --- | --- |
| +0x46, +0x1b5 | `drop_in_place<ext::L1Error>` | FDE `0x44e0810` |
| +0x75 | `ext::resolve` | GOT `0x64e7b78` -> FDE `0x3c4a730` |
| +0x109 | `dexreg_submit<St>` | FDE `0x2c343b0` |
| +0x188 | unwrap message | 43 equal `.rodata` bytes at `0x7d3212` |
| +0x18f | Debug vtable | `0x648c5f8`: size 112, alignment 16; drop `0x44e0810`, fmt `0x46ef6d0` |
| +0x196 | panic Location | `0x648b990`: `l1/src/dex_registry/clearinghouses.rs`, line 11, column 29 |
| +0x1a6 | `unwrap_failed` | GOT `0x64df6a0` -> FDE `0x1680c30` |
| +0x1bd | `_Unwind_Resume` | PLT `0x63f0a50` -> jump slot `0x64ee178`, named ELF import |
| +0x1c3 | `panic_in_cleanup` | GOT `0x64df4c0` -> FDE `0x1680cab` |

## Observations and inference

The target's `.eh_frame` gives the exact 455-byte extent. The direct caller
is FDE `0x2c4d2f0..0x2c4e2b8`, at call site `0x2c4dd9d`; the verifier pins
its argument setup and signed call displacement. Focused disassembly is
retained in `target.objdump.txt`.

The state vector is at +0x7c0 (pointer +0x7c8, length +0x7d0), with stride
0x510. The bounds check precedes the name-length check. An out-of-range
index constructs error 0x156 and unwraps. Names with byte length >=101
return 0x158 and the input String pointer. At length <=100 the field +0x58
and state+0x90 go to the resolver. A non-0x1a2 resolver tag forwards the
error; success builds the 0xb8-byte request and calls submit with a false
flag. The request has two `Some(pdi)` pairs, the +0x58 value, the resolved
word, a 20-byte argument, and two empty variant tags.

Names and Rust types remain inferred. In particular the 0x158 payload is
only established as a pointer-sized word; this packet does not establish
its lifetime or ownership. Error variants are layout projections. Resolve,
submit, drop, formatting, and unwind **implementations are not matched**.
Exact destination binding is not full helper equivalence. Dependencies
receive no first-party body credit. The four tests use synthetic callee
substitutes to check caller branches and argument forwarding, not invented
callee business semantics or captured execution.

## Reproduce and controls

From the repository root:

```sh
python3 research/work-items/RE-007-i3920-register-lower-bindings/verify.py
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-007-i3920-register-lower-bindings/Cargo.toml
(cd research/work-items/RE-007-i3920-register-lower-bindings && sha256sum -c MANIFEST.sha256)
```

Rust 1.95.0, opt-level 3, overflow checks, one CGU, non-LTO, PIE; exact flags
are printed in `offline.log`. The dependency is the committed local `ext`
crate; Cargo.lock requires no registry packages. `verify.py` uses existing
ELF/FDE readers from the limits packet and pyelftools. Two fresh offline,
locked release builds must agree and equal the original committed witness.
The source's path remap and unwrap coordinate generate the actual Location
without patching the object. No captured code is executed.

All **27 controls** must fail: ten masked target redirects, ten substituted
source symbols, a non-relocation opcode change, message/path/Location/Debug
size changes, and two dynamic-relocation redirects. Target redirects still
pass the old masked comparator and fail the binding checks. Data and dynamic
relocation controls bypass the top-level digest check to exercise the actual
validators. Rust tests cover byte lengths 0/99/100/101 and multibyte names,
request layout/forwarding, resolver-error propagation, index==len and the
maximum index, including index failure before the name guard.

Initial `make verify` was blocked by stale local submodule `core.worktree`
paths after workspace relocation, then by six unhydrated tracked LFS files.
Only local Git metadata was corrected and the exact pinned LFS objects were
fetched. No imported bytes, pins, tooling or manifests were edited to bypass
these checks. The subsequent baseline verification passed.

Identity remains false. This closes operand ambiguity for one existing lower
caller; it does not close the component denominator, helper semantics, whole
ELF data, or unwind equivalence. Next: recover what resolver `0x3c4a730`
returns and how submit consumes the request, in their owning address slices.
