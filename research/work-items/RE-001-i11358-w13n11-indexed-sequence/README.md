# RE-001 #11358 / #3929: indexed sequence ownership and validation

Component: node-runtime / storage decoding. Worker 11, round 13. Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust. Base/reference is the coordinator w13 commit recorded in
selection.json. Changes are confined to this new packet; no shared source,
existing evidence, catalogue, progress gate or registration is changed.

The new result is a complete **control and ownership contract** for the
528-byte native function `0x4e253d0..0x4e255e0`, including its two cleanup
landing pads. This is a previously unmatched sequence visitor, not the prior
worker's container dispatcher at 0x4d51ec0. The existing alt-state decoder
packet explicitly retains a 528-versus-526-byte candidate mismatch. That
negative result remains open: this packet does not claim compiled identity
or an independently closed native ABI. A registry scan found no overlapping
registered window. selection.json preserves the precise prior negative row;
no shared crate or full mutable catalogue is pinned as an input.

## Startup ownership and bounded scope

The existing mode-2 route replay was run again (route-replay.log). It proves
that CLI tag 2 carries mode 2 to 0x2af0660, polls 0x2af45f0, and forwards the
completed state pointer at result +0x380 through the metadata gate before
engine construction. The ordinary non-validator mode-2 path does **not**
reach the other arm's 0x3c12800 local state-file loader. Its state comes from
the joined builder route described by that packet; this distinction matters
when connecting configuration to state loading. These are reused findings,
not new coverage. The native-field visitor replay also passed.

This packet independently pins the downstream call chain:

- The completed-state gate uses relocation 0x64e7468 -> 0x595aff0; it calls
  0x50d9c50 at 0x595b0e7.
- That decoder calls 0x57c3920 at 0x50d9f55. The typed projection calls
  0x4d51ec0 at 0x57c3950; its array arm calls **0x4e253d0** at 0x4d51f3f.
- The projection at 0x57c39a5 requires variant tag 2. The metadata field
  visitor evidence identifies that variant. A successfully decoded general
  envelope of another variant still fails that enclosing projection.

The path windows, call encodings, actual FDE, actual LSDA and complete
function instructions are frozen in evidence.json. Addresses are ELF virtual
addresses, not file offsets or guessed disassembler bases. No target code
was run or emulated. The chain establishes conditional reachability, not that
an actual startup input used a positional envelope. The map visitor, full
state loader, runtime integration, authentication and opaque helpers remain
outside this packet. No signing or cryptographic work was performed.

## Observations and inference

The function receives an output pointer and an owned vector descriptor with
capacity/pointer/length at +0/+8/+16. Values have stride 72 bytes. The iterator
cursor is advanced before testing each value's sentinel. Its destructor is
0x59d1c50. Labels such as "index" and "content" are inferred from the enclosing
field table and typed projection; the offsets, comparisons and calls are
observations.

1. Empty input, or first value tag `0x8000000000000005`, invokes length error
   0x4eff9e0 with count zero. A present sentinel has already been consumed.
2. The first 72-byte value is copied to a temporary and passed by ownership
   to 0x4d517e0. Return RAX=1 propagates RDX as an error; RAX=-1 uses the
   zero-length error. Other tags continue with RDX as the index. The normal
   numeric helper is known elsewhere to return 0/1; -1 is a preserved native
   branch, not a claim of a reachable valid numeric return.
3. Missing second element or its sentinel invokes the length error with 1.
   Otherwise the second 72-byte value is copied and passed to 0x57d3a40.
   Result tag 7 propagates its payload before any excess-length check.
4. Successful content is copied as 176 bytes into output, followed by the
   full-width index at output +176. The 184-byte combined value is also
   copied to a stack temporary. Only then does length==2 succeed.
5. Excess input calls the length constructor with the original length,
   writes error tag 7/payload, destroys the stack copy through 0x4e4db80,
   then destroys the iterator. It does not destroy an error payload as
   content, nor destroy the successful output on the exact-length path.
6. The LSDA maps the ordinary length constructor, numeric reader and content
   reader to 0x4e255c5 (iterator cleanup). The excess-length constructor maps
   to 0x4e255b6 (completed value then iterator). Both resume unwinding.
   The landing-pad destructor failure route reaches the indirect abort
   boundary at 0x4e255da; panic during destruction is not modeled.

The full FDE is instruction-decodable and ends after the abort call; the
next aligned address is outside it. No function claim is based only on a
comment seed or executable-section membership.

## Implementation and comparisons

sequence.rs uses owned fixed-width values, injected helpers, and RAII guards.
It preserves the observable decode/length-error/drop order and output field
placement. Helpers receive copies representing the target's ownership transfer;
the Rust input slice itself is a testing boundary, not the native Vec ABI.
Helper allocations, actual content interpretation and destructor internals are
not reimplemented. Synthetic error handles are deliberately opaque. Error
outputs compare only the two initialized words; the target does not initialize
the remainder. Success output compares all 23 words. No byte normalization
or executable-byte transplantation is used.

The finite decision table in replay.py is independently expressed from the
pinned branch predicates and call order; it is not an x86 interpreter. It
compares 900 boundary combinations with the compiled Rust executable: lengths
0/1/2/3/8, both sentinel positions, numeric result 0/1/-1, five payload values
including u32 and signed-u64 boundaries and u64::MAX, and content tags 2/5/7.
These are helper-boundary controls, not 900 valid metadata documents or
native differential executions. Complete expected/actual rows are retained
in comparison.tsv.gz. Seven Rust tests additionally assert payload copying,
error precedence and cleanup under four injected unwind scenarios.

Nine source mutants must fail: sentinel, numeric error/none tags, content
error tag, narrowed index, exact length, successful-result destruction,
missing content destruction and missing iterator destruction. Raw failures
are retained in mutations.log.gz. The initial sentinel mutant survived because
the test reused the implementation constant; the replay correctly stopped.
The test now supplies the literal independently observed in #115 and all
nine mutants fail. No negative control was disabled. The 528 byte flips are
separate frozen-body fingerprint checks, not semantic mutation measurements.

## Reproduce

From repository root, with Python 3.12, Capstone 5.0.7, pyelftools and installed
rustc 1.95.0 (59807616e), without network access:

```sh
python3 -B research/work-items/RE-001-i11358-w13n11-indexed-sequence/replay.py
(cd research/work-items/RE-001-i11358-w13n11-indexed-sequence && sha256sum -c MANIFEST.sha256)
```

No arguments are required. The replay checks the entire target digest,
focused frozen evidence, parser source hashes, the FDE/LSDA, exact call
edges, predicate encodings, comparisons and mutants. `--record` is an explicit
review-time evidence collection operation, not used by default. Source-only
binaries are compiled with `rustc +1.95.0 --edition=2024 -C opt-level=2`, with
`--test` for unit tests. There are no Cargo or external Rust dependencies.
Generated executables and intermediate logs stay in ignored scratch/.
GNU objdump 2.42 supplied native.txt.gz. Tools and precise inputs are recorded
in evidence.json and validation.json.

For an isolated replay, copy this packet's regular files, the exact
`tools/fde_extents.py` and `tools/elf_index.py` recorded in evidence.json, and
`artifacts/node/115/hl-node`, preserving repository-relative paths into a
second root. Run the same no-argument command from that root. Both the
assigned checkout and a second absolute root under this packet's scratch
passed (replay.log and isolated-replay.log). No historical Git object,
registry hash or machine-specific Cargo path is needed.

## Validation and limits

Doctor and verify passed on the inspected base. Doctor reported analysis
ready, Ghidra unavailable, and exact rebuild evidence incomplete. The two
focused existing replays and make reproduce passed; retained logs record
those results. Full unsharded tests were deliberately not run per assignment.
Final manifest and staged diff checks passed. `make verify` passed after edits.
`make catalogue-check` failed with `Stale catalogue:
research/catalogue/byte-coverage.json`; that shared file is unchanged by this
packet and was not regenerated. The failure is retained in final-checks.log
and validation.json.

The original task is not complete: no production startup wiring, full state
fixture, complete helper closure, ABI identity, allocator identity, exact
error text, instruction identity or whole-node equivalence is claimed.
The known compiled extent mismatch remains unresolved. The substantive new
validation is the full visitor's ownership/error precedence contract,
including LSDA-confirmed destruction of the stack copy on an overlong-input
error. No acceptance gate or numerical completion credit is requested.
The next bounded question is whether the independently generated sequence
visitor can reproduce the native 184-byte stack-copy cleanup and close the
retained two-byte compiled extent mismatch without altering pinned sources.
