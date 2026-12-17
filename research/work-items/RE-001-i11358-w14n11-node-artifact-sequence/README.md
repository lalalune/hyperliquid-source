# RE-001 #11358 / #3929: NodeArtifact positional decoder

Component: node-runtime / storage decoding. Worker 11, round 14.
Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust; no imported source. Exact checkout and coordinator
reference commits are in selection.json. Only this new packet is changed.
The pre-existing untracked w12 packet was preserved; the dirty checkout was
not switched, reset or updated. No networking or captured-code execution.

The new result is an independently authored Rust **complete control contract**
for the previously unmatched `0x4e249e0..0x4e24dd4` function: all normal
branches, output writes, helper boundaries and recoverable unwind cleanup.
The numeric conversion and map-release dispatch are implemented locally.
The value readers, allocation and error constructors remain opaque boundaries.
This is not a claim of native ABI or compiled-byte identity. The prior
1,012-byte target versus 986-byte rebuild mismatch is preserved in
selection.json and remains unresolved. No existing source was modified.
No registration or progress gate is requested.

## Selection and startup scope

The current registry had no overlapping window. The coordinator w14 reference
was also searched for this address; its README references were the existing
alt-state decoder mismatch and gossip artifact study. Those works establish
field names and portions of decoding but do not supply this Rust ownership,
rounding and error-precedence contract. The seed catalogue has no inferred
address seeds. None of these searches is a whole-repository completeness claim.

The existing mode-2 startup verifier passed again (startup-route.log). Its
actual instruction path carries CLI mode 2 into `0x2af0660`, polls
`0x2af45f0`, forwards completed state at result +0x380 through the metadata
gate, and passes the state pointer to the engine builder. It explicitly
excludes the other arm's `0x3c12800` local state-file loader. These are reused
findings, not new coverage. The native metadata field verifier also passed
(metadata-route.log). Their existing callee and aliasing assumptions remain.

The new packet pins focused downstream call bytes:
`0x595aff0` via startup relocation `0x64e7468` calls `0x50d9c50`, which
calls projection `0x57c3920`, then indexed envelope `0x4d51ec0`. Its sequence
arm calls `0x4e253d0`, which calls content decoder `0x57d3a40`. The object
route reaches `0x4e2a0f0` and enum visitor `0x57c3d80`; the NodeArtifact arm
calls `0x4d518c0`, whose array arm calls the selected function.

This is **conditional parser reachability**, not successful startup with a
NodeArtifact value: the enclosing metadata projection requires tag 2 at
`0x57c39a5`; NodeArtifact is the other typed arm. The frozen field table
`0x64aa878` names `vts`, `hf`, `oqf`. No authentication, signing, network,
or cryptographic procedure is analyzed or run by this packet. The full
config-to-state restoration implementation and accepted metadata pipeline
remain incomplete; this contribution closes one decoder contract within
that general parser's reachable input validation.

## Target observations

All addresses are ELF virtual addresses. evidence.json pins the exact
1,012-byte FDE, complete gap-free disassembly, local branch destinations,
all direct and relocated indirect call targets, and the actual LSDA at
`0x37bf78`. native.txt.gz retains GNU objdump output. No comment seed is used
as a function boundary. The two small destructor bodies are also frozen.

1. The input descriptor has capacity, pointer, length at +0/+8/+16. Values
   have stride 72. Each cursor advance occurs before the sentinel test
   against `0x8000000000000005`. Missing/sentinel first, second or third
   values invoke the length constructor with 0, 1 or 2, respectively.
2. The first reader `0x4dab700` produces four words. Its first word equal
   to `0x8000000000000001` means error; the second word is propagated and
   no acquired-map destruction occurs. Other results become locally owned.
3. The second value must have tag `0x8000000000000002`. Wrong types call
   `0x4d516e0`, destroy that consumed value through `0x4df4ca0`, then release
   the acquired map and remaining iterator. The constructor precedes drops.
4. For numeric subtag zero, the packed constants at `0x451210` and
   `0x450170` split the unsigned word into low32 + high32*2^32 and convert
   to binary64. Subtag one uses signed `cvtsi2sd`. Other subtags move the
   payload bits unchanged. There is no local finiteness or sign validation.
   Under ordinary round-to-nearest/ties-to-even, u64::MAX becomes 2^64;
   signed -1 becomes -1.0. Negative zero and NaN payload bits survive the
   direct floating branch. Malformed numeric subtags are branch controls,
   not a claim they can be produced by the upstream JSON parser.
5. The third reader `0x4d444c0` returns two words. Tag 2 propagates error.
   Other tags and payloads are copied without an additional local check.
   Success writes all 56 output bytes in this order/layout: optional tag
   and payload at +0/+8, four map words at +16..+40, required double +48.
6. A stack copy of all 56 output bytes is made before testing length==3.
   Exact length transfers ownership. Excess length calls the length helper
   with the original length and a different Expected data pointer, writes
   only output tag 2 and error payload, and destroys the stack copy through
   `0x4e52310`. Output bytes +16..+55 remain written but are not owned by
   the caller after error. Early errors leave those bytes untouched.
7. Map release dispatch: first word MIN_I64 invokes `0x5245460` on its
   second-word address; zero does nothing; other words call the relocated
   deallocator with pointer from word one, wrapping capacity*40, and zero
   in EDX. The combined-result destructor applies the same logic at +16.
   Valid allocation descriptors are assumed; synthetic capacity controls
   never access or free native memory in this model.
8. Iterator destruction through `0x59d1c50` follows all normal outcomes.
   A consumed sentinel is not counted among the remaining elements.

Names such as map, required double and optional double are type inferences
supported by existing field evidence. Offsets, tags, arithmetic, calls and
ordering above are direct observations. Error message text, allocator ABI,
map representation internals and helper behavior are not inferred from names.

## Unwind and independently authored Rust

The LSDA supplies cleanup-only landing pads for the selected helper calls:

| Throwing boundary | Landing pad | Local cleanup before iterator/resume |
| --- | --- | --- |
| First length diagnostic / first reader | `0x4e24db9` | No acquired map |
| Missing later field / optional reader | `0x4e24da1` | Acquired map |
| Invalid second type constructor | `0x4e24d8c` | Consumed second value, then map |
| Excess-length diagnostic | `0x4e24d7d` | Completed stack copy |

The remaining LSDA rows, including destructor-failure action 1 and abort
calls, are retained. The safe Rust model does not model a destructor that
panics while unwinding, the unwinder ABI or helper-internal ownership.
Five injected unwind tests use the corresponding RAII ownership states.

sequence.rs accepts fixed-width values and injected helper results; it is
not a native Vec/layout adapter. RAII guards preserve transfer and cleanup
ordering. Tests never dereference synthetic pointers. Error writes preserve
uninitialized/previous output bytes, using a known prefill for comparison.
The complete-result stack copy is modeled as its own owner on the excess
and unwind paths. Helper-consumed inputs are deliberately outside these
local guards, matching the observed transfer boundary.

## Comparisons and controls

The final replay passes five Rust tests and 5,325 input comparisons against
an independently expressed static decision table derived from the pinned
branches and stores. comparison.tsv.gz retains every input, expected output
and actual output/event sequence. This is not differential execution of the
captured node, and no x86 interpreter is used.

Cases include lengths 0/1/2/3/4/8, all three sentinel positions, map error
and ownership niches, invalid second types, optional helper success/error,
integer and floating branches, and values immediately around every power
of two. The unsigned reference additionally checks the algebra obtained
from the actual packed constants against integer-to-binary64 rounding.
Floating NaN cases compare bits without arithmetic. Unit tests separately
check fixed expected rounding bits, output-tail preservation, error
precedence, successful ownership transfer and unwind destruction order.

Eleven source mutants must fail the same full input matrix: wrong sentinel,
map error niche, numeric kind, unsigned/signed conversion, narrowing signed
input, canonicalizing NaNs, optional error tag, exact length, omitted map
release, omitted completed-value release, and omitted rejected-value release.
mutations.log retains mismatch counts and the first complete counterexample.
The 1,012 single-byte fingerprint controls only validate frozen-body
corruption detection; they are not semantic coverage or mutation coverage.

No normalized comparison or native code identity is claimed. The previous
986-byte compiled candidate is not reused or altered. Helpers, native ABI,
data/vtable closure, exact compiler shape and whole-ELF identity remain open.

## Reproduce

From repository root, no arguments or network required:

```sh
python3 -B research/work-items/RE-001-i11358-w14n11-node-artifact-sequence/replay.py
(cd research/work-items/RE-001-i11358-w14n11-node-artifact-sequence && sha256sum -c MANIFEST.sha256)
```

Installed Python 3.12.3, Capstone 5.0.7, pyelftools and rustc 1.95.0 are used.
GNU objdump 2.42 supplied native.txt.gz. Rust builds use
`rustc +1.95.0 --edition=2024 -C opt-level=2`, with `--test` for unit tests.
Only authored binaries execute. There are no external Rust dependencies,
Cargo registry hashes or machine-specific Cargo paths. `--record` explicitly
collects evidence; normal replay verifies frozen evidence and the manifest.
Generated source mutants, executables and transient outputs use ignored scratch/.

The isolated replay copies only this packet's regular files,
`tools/fde_extents.py`, `tools/elf_index.py` and `artifacts/node/115/hl-node`,
preserving their repository-relative paths under a second absolute root.
Those parser files are hash-pinned in evidence.json; the full target digest
is checked before parsing. No historical Git objects are required.

## Validation and limits

Doctor and verify passed before editing; doctor reports analysis ready and
exact rebuild evidence incomplete. Both focused route checks and make
reproduce passed. replay-record.log preserves two initial failed boundary
checks: a projection excerpt ended inside an instruction. It now ends after
the actual conditional branch at `0x57c39ab`; no control was removed.
Final replay, isolated replay, manifest, diff and repository-check results
are recorded in validation.json and the accompanying logs. `make verify`
passed; `make catalogue-check` reports stale shared byte-coverage.json,
which was left unchanged. An initial diff check found a trailing blank
line in rust-tests.log; that log was trimmed (the full output remains in
replay-record.log). Packet-local attributes keep the two gzip files out
of inherited LFS storage; indexed blobs are checked as real gzip data. The coordinator's
sharded tests are not repeated as an unsharded full make test.

This is a bounded partial result, not completion of #11358 or #3929. No
production startup integration, real state fixture, full parser/helper
closure, exact error strings or native compiled identity is established.
No numerical completion credit is requested. Next: reconstruct the native
map result representation and calling convention sufficiently to rebuild
this complete visitor and resolve the retained 26-byte extent mismatch.
