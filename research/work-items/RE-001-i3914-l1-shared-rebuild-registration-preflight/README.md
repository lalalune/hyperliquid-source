# RE-001 #3914: registration preflight before token-ID policy

Component: l1-shared, token-ID registration caller. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `28db14324bba70fec04fd2692ad2adbec7958044`. Independently authored MIT Rust.
Static inspection only; no captured executable was run. No gates requested.

## New bounded recovery and overlap

The name/decimal policy packet begins at `0x3c48c4c`; the duplicate-name gate
and ID insertion come later. This packet implements the preceding preflight
`0x3c48b8a..0x3c48c4c` (194 bytes), which was absent from the token-ID crate.
It does not repeat the owner removal from the previous worker increment.
The generic L1Map entry at `0x3cd39b0` was rejected as a candidate because
RE-008-node115-l1map-entry-layouts already reproduces it. The existing asset
name resolver `0x421a8b0` is credited to RE-007-node115-asset-name-lookup and
RE-004-i3908-b2-asset-lookups; it is a callback boundary here. The fee error
string already appears in RE-004-node115-assets-meta-deployer-qtys, for a
different function. Reusing that string earns no new literal coverage.
The seed catalogue reports no inferred reference-address seeds. No changing
catalogue or whole crate is pinned; records pin the precise new sources,
original body, selected instructions, literals and resolver relocation.

## Observations

All coordinates are linked ELF VAs. The decoded `.eh_frame` bounds the parent
at `0x3c48b40..0x3c49212` (1,746 bytes). Replay decodes its complete instruction
stream and checks every direct branch destination. This is one containing
function, not a claim that the selected phase is a separate native function.
`observations.asm` retains the original phase; records also retain small input
load and later pointer-copy excerpts supporting the optional-string reading.

* Input `+0x38` is loaded into R13 and `+0x40` into R15. Only when R13 is
  nonzero does `(R15 - 51) mod 2^64 < 0xffffffffffffffce` reject. Equivalently,
  a present length must be in 1..=50. At `0x3c49084..0x3c4908f`, the same R13
  is the memcpy source and R15 is its byte count. The restriction is on bytes,
  despite the literal's wording "characters". The zero-pointer case ignores
  the length. No dereference of an absent pointer is introduced by the model.
* Qword input `+0x48` must be <= `0x186a0` (100,000), tested unsigned. The
  length error takes precedence over the fee error. Both bypass the resolver.
* `0x3c48c10` calls through `0x64e69b8`. Its ELF RELATIVE relocation (type 8)
  resolves to `0x421a8b0`. The arguments are the previously loaded name pointer,
  length and input `+0x20` resolver context. Exactly the 16-bit result tag
  `0x1a2` rejects; every other tag reaches the destructor at `0x42320d0` and
  then the later policy at `0x3c48c4c`. No narrowing to an 8-bit tag is valid.
* Each rejection writes tag `0xee`, a pointer to its diagnostic, and its exact
  byte length (56, 51, 38), then branches to the shared failure exit
  `0x3c48f44`. The three diagnostic strings are recorded verbatim from #115.

Names `full_name`, `fee_share_e5`, and `ExistingPerp` are inferences from the
pointer use and diagnostics. The API takes `Option<u64>` and a lazy `FnOnce`
resolver tag to represent the verified gate inputs. It assumes valid native
optional-string metadata; arbitrary pointers and native memory are not exposed.
The resolver result's destruction, error payload ABI and allocations remain
outside this safe gate projection.

## Implementation and replay

New source: `src/node115-token-id/name-gate/src/preflight.rs`; new integration
test: `src/node115-token-id/name-gate/tests/preflight.rs`. Like the existing
standalone recoveries, the test includes the module by path. No previously
pinned crate root or dependency manifest is changed, and the new module is not
yet exported or integrated into the full registration path.

Run from repository root, with no required arguments:

```sh
python3 research/work-items/RE-001-i3914-l1-shared-rebuild-registration-preflight/replay.py
```

Requires Python, pyelftools, Capstone and rustc 1.95.0. Replay authenticates the
full artifact and compares all focused records, including both source hashes.
It compiles and runs authored Rust only, at optimization levels 0 and 3,
edition 2021, one compiler at a time. Outputs are in a fresh ignored work/
directory. The optional `--record` switch is for authoring new evidence only;
normal replay never updates expectations.

Four tests per profile cover absent/present names, zero/1/49/50/51/52 lengths,
unsigned and signed boundaries through u64::MAX, fee boundaries and precedence,
callback counts, UTF-8 byte lengths, and all 65,536 possible resolver tags.
The length oracle independently evaluates the native wrapping subtraction and
unsigned comparison. Seven static corruption controls reject digest, FDE end,
callee, opcode, length bound, fee bound and tag changes. Five compilable Rust
mutants change the lower/upper length bound, inclusive fee boundary, resolver
tag or optional-name bypass; all must fail behavioral tests.

## Validation and limits

See validation.txt for actual outputs. `make doctor verify` and `make reproduce`
passed; replay is additionally run at two isolated absolute roots containing
only this packet, its two source files and the authenticated target artifact.
Focused Cargo integration also passed, four tests in each profile:

```sh
CARGO_TARGET_DIR="$PWD/work/preflight-cargo" cargo test -j2 --locked --offline --manifest-path src/node115-token-id/name-gate/Cargo.toml --test preflight
CARGO_TARGET_DIR="$PWD/work/preflight-cargo" cargo test -j2 --locked --offline --manifest-path src/node115-token-id/name-gate/Cargo.toml --test preflight --release
sha256sum -c research/work-items/RE-001-i3914-l1-shared-rebuild-registration-preflight/MANIFEST.sha256
git diff --check
```

Full suite/catalogue checks and registry changes remain coordinator-owned.

This is a semantic reconstruction of three ordered guards, **not** a complete
native-function recovery or a compiler byte match. No aligned-byte percentage
or whole-function coverage is claimed. No target execution, runtime differential
comparison, compiler/ABI identity, destructor/unwind equivalence, or complete
registration integration has been established. Existing policy, ID derivation,
container insertion and owner removal are separate evidence, not new credit.
Next: connect the established phases through an owned registration API after
resolving the crate-root evidence pins and complete input/result ownership.
