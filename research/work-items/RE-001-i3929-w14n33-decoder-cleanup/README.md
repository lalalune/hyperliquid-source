# RE-001 #3929 worker 33: cross-CGU decoder cleanup recovery

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d5b5674f36e497e62eba497860bcba06577a1536`, the available
`refs/remotes/coordinator/w14`. Component: serialization caller/helper closure;
these shared drop helpers retain dependency attribution, not first-party ownership.
All addresses below are original ELF virtual addresses. New packet only; no
implementation, test, pinned evidence, registry or acceptance gate is changed.

## Blocker result and distinct recovery

The requested focused regression passes on this base: 2 tests, 0 failures,
including the existing four negative controls. `before.log` preserves the full
result. The reported failure at 7d372a5f08 was not reproduced; no cause or fix
at that historical commit is claimed. The available checkout already contains
work/index, so no index regeneration was necessary. No test expectation was
refreshed, bypassed or weakened.

Fallback question: how does the cross-CGU decoder at 0x232dae0 clean up its
partially built vector when an element release unwinds? Recover the element
walker 0x2325ab0..0x2325b64 (180 bytes), its pair cleanup helper
0x22fb580..0x22fb5e7 (103 bytes), and its allocation wrapper
0x22ff460..0x22ff4b6 (86 bytes), including exact LSDA transitions.

Prior evidence already recognizes these addresses as structural dependency
copies. `prior-comparisons.json` retains the exact focused rows, including
non-raw equality and differing helper destinations. In particular the wrapper's
canonical body calls 0x153deb0, whereas this body calls 0x2325ab0. A relocation
mask is insufficient to establish the cleanup behavior. This packet adds the
actual decoder-to-walker-to-pair cleanup relationships and landing-pad contract;
it does not claim three previously unknown addresses or new compared bytes.
Current registry overlap is checked and reported by replay (none at this base).
Existing catalogue references and structural copies remain intact.

## Observations

The caller 0x232dae0..0x232dd2f is one of the original 100 cross-CGU Location
FDEs, categorized as a composite vector decoder. Its normal error path calls
0x2325ab0 at 0x232dc8c, then conditionally releases the allocation. Its unwind
path invokes the pair helper at 0x232dd07 and the wrapper at 0x232dd1c.

The walker reads live length at object +16 and data pointer at +8. Empty length
returns without touching an element. Each element spans 16 bytes and contains
two pointers. Each pointed-to counter receives a locked decrement; a zero result
calls its corresponding slow helper. GOT slots 0x64e4f98 and 0x64e4fa0 have
R_X86_64_RELATIVE addends recorded independently from .rela.dyn in findings.json.
No normalization is used for these observations.

The first slow call at 0x2325af7 has LSDA range [entry+71, entry+74) and landing
pad entry+0x67. That pad releases the current second member before advancing.
The second slow call at 0x2325b06 instead lands at entry+0x84, bypassing a second
release of that member. Both converge at 0x2325b37 and iterate the remaining
pairs using 0x22fb580 before resuming the original unwind. The pair helper itself
has a landing pad at +0x3f to release its second member if the first slow call
unwinds. Calls during cleanup have separate nonzero-action LSDA entries; this
packet records them without claiming a complete interpretation of personality
actions or runtime panic policy.

The wrapper calls the walker at +7. Its LSDA maps that five-byte call to +0x33.
Both normal and unwind paths read allocation capacity at object +0, skip the
allocation call for zero capacity, and otherwise pass data pointer +8, size
capacity << 4, and EDX=0 to the same GOT slot 0x64df4a0. The unwind path then
calls _Unwind_Resume at 0x63f0a50. Thus live-length traversal and capacity-based
allocation release are distinct, and allocation cleanup survives walker unwind.

## Inferences and limitations

The locked counters and slow paths are consistent with a vector of pairs of
Arc-like owners. Concrete Rust type names, slow-helper payload destruction,
allocator ABI naming, action-table personality semantics and runtime behavior
remain unresolved here. Shared helper attribution is not transferred to the
serialization component. The full parent decoder is decoded to validate call
boundaries but its complete value schema is not newly recovered.

No Rust implementation or compiled equivalence is claimed. No captured code is
executed or emulated. Zero new registered bytes; all full-scope gates retain
their existing values. Next question: independently recover the two slow helper
payload layouts and their unwind behavior to close this decoder's destruction
closure.

## Reproduce and controls

From repository root, on Linux with Python 3.12.3, capstone 5.0.7 and repository
tools (GNU objdump 2.42 used for disassembly; trailing whitespace stripped):

```
make doctor verify
python3 -B tools/run_tests.py tests --only test_bincode_fork_cross_cgu_identity_115.py
python3 -B research/work-items/RE-001-i3929-w14n33-decoder-cleanup/replay.py
make verify
git diff --check
```

`findings.json` holds complete instruction decodes, body hashes, exact FDE/CIE/
LSDA coordinates, complete call-site tables and helper slot relocations for the
four bounded functions. Replay parses the current ELF directly without relying
on ignored indexes or historical Git objects. It validates exact extents, full
instruction coverage and landing-pad instruction boundaries; compares all
focused evidence; and checks the historical focused rows against current files.
It rejects target-byte mutation, changed element stride, wrong allocation size,
substitution of the canonical helper destination, wrong zero-capacity unwind
branch, missing wrapper landing pad, and a landing pad that skips the second
member. Semantic controls run below the target hash check, so their rejection
is not merely the artifact digest check. The complete packet manifest excludes
only itself. The coordinator runs the full suite; this worker does not duplicate
it. `doctor-verify.log` retains initial verification and missing rebuild/tool
capabilities. `validation.log` retains final focused checks and replay results.
