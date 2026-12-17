# RE-001 #11390 / #3929: complete spawn caller boundary at 0x4e391b0

Component: foundation / rust-std thread lifecycle. Worker 39, new packet only.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`, coordinator/w11 snapshot.
No fetch, networking, captured execution, thread creation, or shared-file edits.
Independent Rust and replay code are MIT. The installed official Rust 1.95.0
sysroot supplies standard-library compilation metadata (MIT OR Apache-2.0);
no source was copied from inferred decompilation or outside the checkout.

## Bounded question and result

Can the **entire** uncovered `std::thread::spawn` caller at ELF VA
`0x4e391b0..0x4e39251` be reconstructed with an explicit builder boundary,
including success transfer and error unwinding? The independent Rust caller
builds and passes five offline boundary tests. **It does not match the complete
target body:** candidate 158 bytes, target 161 bytes. Both full byte strings,
all object relocations, differing offsets, and disassemblies are in `replay.log`.
No normalization, byte-window registration, numerical credit, or gate change.
The target is read only as ELF data; even the compile-only builder probe is not
executed. The native tests replace the builder with a synthetic pure Rust fixture.

This is new caller reconstruction work, not a new claim for the already known
panic suffix. `RE-002-node115-dep-rust-core-result-and-option-proof` explicitly
reported that its spawn object's full extent did not match and compared only
the panic sequence. `RE-005-node115-packet-cell-context` identified the builder
edge. This packet adds the complete caller model, complete-extent comparison,
ABI boundary tests, and mutation controls. Its replay checks **all** registry
shards for overlap; none register this caller at the recorded base. Existing
callee evidence is reused by checking its live #115 body hashes, without credit.

## Observations

All addresses below are ELF link-time virtual addresses. The actual FDE is at
`0x1302470`, CIE `0x103d604`, LSDA `0x37cdc0`; the decoder rechecks these records
and the 161-byte extent. Every byte decodes. The normal return is at +89;
the error branch at +63 targets +90. The remaining blocks contain the panic
call, `ud2`, error destructor, resume, and double-panic cleanup call.
This is a complete unwind-described body, including cleanup, not a seed span.

- The caller reserves 64 stack bytes, writes the `Option<String>::None` niche
  `0x8000000000000000`, forwards its one-word capture on the stack, and clears
  EDX, R8D, and R9D before calling `0x5613a70` at +45. RCX is intentionally
  unspecified under the absent stack-size option. Return storage is stack +16.
- The first result word is tested for zero. On nonzero, all three words are
  copied to the caller's return storage. On zero, the second word is moved
  to the error temporary. No successful thread handle is fabricated in tests.
- The diagnostic is exactly `failed to spawn thread` (22 bytes) at `0x9187b9`.
  Location `0x649da88` resolves through its RELATIVE relocation to official
  `std/src/thread/functions.rs:131:29`, compiler commit
  `59807616e1fa2540724bfbac14d7976d7e4a3860`.
- `0x649db98` is the error Debug vtable: size/alignment 8/8, drop function
  `0x4e509c0`, Debug thunk `0x5ca5610`, resolving to `0x5ca7ea0`.
- Calls +126/+142/+150/+155 resolve to `Result::unwrap_failed` (`0x1680c30`),
  `drop_in_place<io::Error>` (`0x4e509c0`), `_Unwind_Resume` PLT (`0x63f0a50`),
  and `panic_in_cleanup` (`0x1680cab`). The replay checks target FDEs, body hashes,
  catalogue identities, actual GOT addends, and the PLT's dynamic symbol.
- The builder's full FDE is 1,918 bytes at `0x5613a70`. Its observed calls to
  thread name conversion, spawn hooks, and Unix `Thread::new` establish the
  thread-lifecycle family independently of proximity. The existing catalogue
  labels it a compiled sibling with differing type-dependent referents;
  **its concrete closure and return type remain unknown**.

## Inferences and independent implementation

`model.rs` expresses the caller's control and data flow using a three-word
handle with a nonzero first word and `Result<Inner, io::Error>`. These are ABI
representatives, not recovered names for private types. Name=None,
stack-size=None, no-hooks=false, scope=null, and a one-word capture reproduce
the observed builder argument locations under the pinned compiler. The imported
`builder_boundary` is explicitly unresolved; no implementation of thread
creation or an alleged complete std library is supplied. Error layout and
cleanup use the actual official Rust `io::Error` implementation.

The compiler emits a GOT call to the imported builder instead of the target's
direct call, different stack slot assignment, and different success-copy
instructions. The model's panic location naturally names this packet, not the
original library file. These differences are retained, not masked or patched.
The raw positional diff over the common prefix is diagnostic only, **not** an
aligned-window comparison or correctness percentage. Two independent builds
produce identical entire object files. No byte transplants, assembly, or source
path spoofing is used.

## Reproduce

From the repository root, using the assigned `./run` controller:

```sh
python3 -B research/work-items/RE-001-i11390-w11n39-thread-spawn/replay.py
(cd research/work-items/RE-001-i11390-w11n39-thread-spawn && sha256sum -c MANIFEST.sha256)
git diff --check
```

`replay.py` has no required arguments. It authenticates #115, decodes actual FDEs
with repository `tools/fde_extents.py`, uses Capstone and pyelftools for bounded
static inspection, builds twice with
`rustc +1.95.0 -O --crate-type=lib --emit=obj model.rs`, then builds/runs the
independent tests with `rustc +1.95.0 -O --test` and `--test-threads=1`.
Temporary build files are confined to this packet and removed. Exact versions
and full raw output are retained in `replay.log`. No Cargo graph or dependency
lock is invented for this single-file std-only probe.

Positive controls: nonzero handle-word boundaries at 1, 4, signed maximum,
sign bit, and unsigned maximum; the zero result niche; OS error panic prefix;
owned error dropped exactly once; builder unwind propagated unchanged.

Negative controls: all 1,288 caller single-bit mutations and two extent changes
fail the pinned complete-body check. Five independent destination mutations
(two GOT referents and three direct-call displacements) fail the callee check.
Four Rust source mutants (wrong default hooks, swapped success words, wrong
panic prefix, leaked error) compile and fail their tests. The complete mutant
failure logs are retained. These controls check the comparator/model, not
captured runtime behavior. An early test incorrectly expected Display text in
`Result::expect`; it was corrected to the actual Debug text `CountedError`.

## Evidence and limits

Change types: non-ui.
Test results: initial `make doctor verify` passed; `make reproduce` passed
(`reproduce.log`). The packet replay passes all five Rust tests and rejects all
specified corruptions. Final manifest and repository verification are reported
in the worker result.
Proof of change: previously no independently testable full caller boundary;
now a buildable whole-caller model, full failed byte comparison, and deterministic
no-argument static replay are present.
Runtime logs: `replay.log` is exclusively offline source-built test output and
static ELF comparison. `reproduce.log` is inventory reproduction output.

This remains a **partial recovery**. Unequal extents and helper/type boundaries
prevent a full equivalence claim. Target execution, pthread behavior, LSDA
semantic equivalence, full builder recovery, concrete closure identity, and
whole-node integration remain untested. Next question: recover the concrete
builder result/capture types and original inlining boundary to close the
158-vs-161-byte caller mismatch without changing bytes or hiding relocations.
