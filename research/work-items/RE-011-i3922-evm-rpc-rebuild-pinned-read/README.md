# RE-011 #3922: recover the encoded-key pinned-read callee

Component: evm-rpc, at its storage dependency boundary. Target: Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: `120f09890` (round-8 branch from fetched main).

## Result and scope

The existing key-read adapter calls `0x3d5e960` but leaves that backend operation
opaque. This change independently implements its normal-return resource and
result handling in `src/evm-rpc/src/pinned_read.rs`, exported by `store.rs`.
It uses an explicit safe backend trait: create options, perform the borrowed-key
lookup, copy a C error with lossy UTF-8 conversion and release it, destroy options,
and retain a successful pin until its owner drops it. No dependencies were added.
This is callable Rust logic, not a live RocksDB binding or complete RPC handler.

The **complete 569-byte target FDE** is compared with an independently authored
compiler probe. Two builds produce identical **458-byte** bodies. This is an
**extent mismatch**, with 139 target and 118 source instructions. All 15 call
occurrences have corresponding source relocation roles, plus the same complete
152-byte error literal. No aligned/normalized byte score, raw-equal function,
helper identity, or acceptance gate is claimed. The complete retained compiler
bytes are unchanged; nothing is spliced, padded or transplanted.

## Selection and prior work

The round-8 priority started at the highest direct callee of the previously
recovered storage read adapter `0x3d48700`. `0x3d9e820` is already registered in
RE-009-i3910-storage-relocations-wave4. The next lower substantial callee,
`0x3d5e960`, has prior static/behavioral evidence in RE-011-storage-read-115 and
RE-009-node115-storage-behavior-emulation but no compiler comparison registered
at this base. The latter's emulation is prior evidence; this replay neither runs
nor emulates captured instructions. The existing Rust `evm-rpc` crate has no
pinned-read implementation. Registered C helpers at `0x5d34c90`, `0x5d34d20`, and
`0x5d34e40` remain credited to RE-002-node115-rocksdb-snappy-source-link.

`git log --all` was checked: the pending storage-key read and slot-string commits
are preserved and their files are untouched. No prior packet, manifest,
registration, gate or generated file is edited. The seed catalogue has no
inferred seeds. The component registry assigns the modified crate to evm-rpc.

## Observations and interpretation

Coordinates are original ELF VAs; the target body file offset is `0x3d5d960`.
`observations.json` records the exact FDE, CIE, LSDA, complete body hashes,
instruction witnesses, 17 local branch destinations, all 15 calls with raw bytes,
GOT relocations and all 16 compiler RELA records. `target.asm` and `source.asm`
retain complete bounded disassemblies with instruction bytes and no trailing
spaces. FDE extent and complete decoding are checked separately.

- Direct caller `0x3d4876c` targets `0x3d5e960`. Input key fields loaded from
  offsets 0/8/16 are capacity/pointer/length, consistent with earlier key builds.
- `0x3d5e98b` calls the options constructor. A null result at `0x3d5e9ab` selects
  the complete 152-byte error at `0x7bd742`; lookup is skipped. The common exit
  still passes the null handle to destruction at `0x3d5eb49`.
- Lookup `0x3d5e9d0` passes the database, options, key pointer, key length and an
  initially null error out-pointer. `0x3d5e9de` checks the error before inspecting
  the returned pin. `strlen`, lossy conversion, and `free` occur on the error arm.
  Empty C errors remain errors; malformed UTF-8 is replaced, not rejected.
- The no-error arm at `0x3d5ea92` distinguishes null from nonnull pins. Success
  writes niche `0x8000000000000000`, a separate 0/1 presence tag at output +8,
  and, when present, the pin at +16. Error output is an owned string triple.
- The owned key is released before the options on normal exit. The landing pad
  releases the key then calls `0x3d59410` and resumes unwinding. The safe Rust
  projection expresses this nesting; it does not prove native LSDA/CFI identity.
- The caller's pin release at `0x3d487cc` resolves through `0x64e61b8` to
  `0x5d35010`. The Rust `PinnedValue` mirrors ownership, while backend tokens and
  callbacks remain abstract. The backend must return normally and provide valid
  non-owning handles; on error, the pin result owns no resource.

`candidate.rs` is a separate FFI-shaped compiler probe, not the integrated
trait implementation. It models two empty optional owned buffers plus the
options handle, as observed in the native cleanup object. Role correspondence
is weaker than call-target identity: its C stubs abort, and its MIT allocator
shim uses libc instead of target jemalloc. Neither linked probe nor stubs run.
The safe crate implementation is the code exercised by behavioral tests.

## Reproduce

From a fresh repository root, without arguments or rewriting tracked files:

```sh
python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-pinned-read/replay.py
sha256sum -c research/work-items/RE-011-i3922-evm-rpc-rebuild-pinned-read/MANIFEST.sha256
```

Requirements: retained target, installed Rust 1.95.0, C compiler, Python,
Capstone and pyelftools. Exact versions are in observations.json. No network,
captured execution, external backend or new package is needed. The probe uses
edition 2024, opt-level 3, overflow checks, one CGU and ThinLTO. It is built twice
sequentially; compiler bytes, symbols and RELA records must agree. Cargo builds
use `--offline --locked -j 2` and existing manifests/locks. All products and
mutation sources go under ignored `work/round8-44/replay`.

Three focused tests run against the actual crate in debug and release: 16
key/presence combinations at lengths 0, 1, 2, 52, 54, 255, 256 and 4096; null
options; and 14 error/pin combinations covering empty errors, ASCII, invalid
and truncated UTF-8, overlong sequences, and bytes after the C terminator.
The null-options test checks the complete 152-byte message.
Five static controls reject changed branch/output operands or a wrong source
call role independently of the whole-image hash. Five compiled source mutations
must fail: wrong error precedence, omitted pin release, lost replacement
characters, omitted error release, and ignored NUL termination.

## Verification and remaining gaps

The initial raw-FFI crate integration failed the crate's `forbid(unsafe_code)`
policy. `initial-build-failure.log` preserves the actual failure. The final
implementation uses safe backend tokens; the policy is unchanged. The FFI probe
remains confined to this packet and is read statically.

See `verification.log` for the final replay and `validation.txt` for repository
checks. The full suite and catalogue updates remain coordinator-owned.
No target code is executed or emulated. There is no production C backend,
ABI/layout identity for the safe trait, target allocator identity, transitive
backend proof, unwind-table comparison or whole-component identity. Native
capacity/allocation failure behavior is not reproduced by the safe API.
The mismatch includes register allocation, block placement, output-store timing
and cleanup code; matching call-role counts do not equate those instructions.

Next: connect the independently reviewed storage-key adapter to an authorized
backend implementation, and resolve the compiler/layout mismatch without
counting this body as a matched window. No gate change requested.

Resumed verification: all 95 existing evm-rpc crate tests pass. The final
90-second fetch attempt timed out (exit 124, no output); available origin/main
`0bca4cc9c081e99684d89d2affccf61273076899` was inspected and has no overlapping
pinned-read implementation. This increment stays on the existing branch; the
coordinator must check freshness before integrating.
