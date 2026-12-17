# RE-005 #3929: complete ClientBlocks result adapter comparison

- Component: serialization, ClientBlocks decoder ownership boundary.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source/reference base: `b2ebe0cd1` (full revision in offline.log).
- Status: independently authored MIT Rust, complete selected function byte
  comparison, and static caller/callee binding. No gate or registry change.
- New files are confined to this packet. No imported or prior evidence changes.

## Missing implementation and overlap

The ClientBlocks grammar and decode-ownership packets already identify
`0x5ab7f10 -> 0x4fbad90` and the successful pair of owner pointers. Their
observations are credited, not claimed as new discovery. The register-edges,
exception-edges and vector-drop packets cover downstream cleanup. The prior
allocation-boundary packet already resolves `0x5963650`, so that proposed next
question was excluded. The client-result-wire implementation handles wire tags,
not this native result adapter.

The checked main and previous worker branches had no Rust implementation or
registered window for `0x5ab7f10`. This packet supplies the missing complete
74-byte implementation comparison and exact output footprint, retaining the
outgoing decoder as an explicit external dependency. The seed catalogue has no
inferred seeds. See freshness.log for final main inspection; this is a selected
function, not a claim that the serialization denominator is complete.

## Binary observations

Addresses are original ELF VAs, ends exclusive. Actual `.eh_frame` parsing
establishes `0x5ab7f10..0x5ab7f5a`, 74 bytes, no LSDA, 23 instructions.
The body SHA-256 is
`43ac297470e8c9994d5f10a8798a2a168dd9dc0ca3c31ac274001979515c5f0a`.
The FDE record, file offset, complete normal CFG and compact instruction bytes
are retained in observations.json and instructions.tsv. No padding is included.

The sole call at `0x5ab7f1b` passes temporary storage in rdi and forwards the
reader in rsi to the actual decoder FDE `0x4fbad90..0x4fbb008`. On return:

| Tag byte | Reads/copies from temporary | Output bytes written |
| --- | --- | --- |
| `0x12` | tag and 16-byte owner pair at +8 | 0, 8..23 |
| every other value | tag, 7 bytes at +1, pair at +8, word at +24 | 0..31 |

The seven-byte copy uses overlapping four-byte moves at +1 and +4. The success
branch leaves output bytes 1..7 and 24..31 untouched, and does not read the
corresponding inactive temporary bytes. Both paths return the original output
pointer in rax. This adapter does not increment, decrement or interpret the
owner words. Values above the decoder's semantic tag range are tested only as
adapter mechanics; no claim is made that the real decoder emits them.

Selected incoming binding is rechecked by decoding the entire caller FDE
`0x5aac7c0..0x5aacc22`: `0x5aac96c` loads this adapter into rdx, the next two
moves preserve rdx, and `0x5aac979` calls vector reader `0x5824f20`. This is
prior context revalidated at instruction boundaries, not a new exhaustive xref
census. Outbound callee internals and vector callback execution are not included
in the 74-byte comparison denominator.

## Independent Rust and comparison

adapter.rs uses a 32-byte temporary aligned for u64, an opaque 16-byte SIMD storage
carrier wrapped in MaybeUninit, and ordinary Rust pointer copies. The carrier
preserves possibly uninitialized payload padding without interpreting it as an
integer. Only the initialized tag is interpreted. No assembly, embedded target
bytes, source copied from a decompiler, or machine-code patching is used.
The carrier is an explicit reconstruction choice, not a recovered original
Rust type. Initial array/scalar representations produced different extents;
they were not counted as matches.

Pinned rustc 1.95.0, x86_64-unknown-linux-gnu, compiles this dependency-free
fragment directly; no speculative Cargo graph is introduced. Exact flags and
tool versions are recorded in observations.json. Builds are sequential, at most
one job. Both independent object builds are byte-identical, including a second build
from a relocated copy of the source. The object has one
`R_X86_64_PLT32` relocation, offset 12, addend -4, symbol `decode_client`.
GNU ld places the compiled section at the original VA and resolves that symbol
to the independently checked target call destination. The placement script uses
an explicit section address and SUBALIGN(1); the source section is already
16-byte aligned at that VA. A first script using only the location counter
failed the section-address check and was corrected, without changing bytes.

The resulting complete symbol is **74/74 raw-equal bytes, with no masks**.
Both symbol size and output section size must equal the entire target FDE.
Only linker-produced code is compared; no bytes from the target are transplanted.
The linked comparison artifact is never executed. Its external decoder symbol
has an absolute address but no body. Its unwind section is discarded for this
code-only comparison; unwind metadata identity is not claimed.

## Replay and verification

From the repository root, with the hydrated target, Python, Capstone 5.0.7,
pyelftools, rustc 1.95.0 and GNU binutils:

```sh
python3 -B research/work-items/RE-005-i3929-serialization-ownership-client-adapter/replay.py
sha256sum -c research/work-items/RE-005-i3929-serialization-ownership-client-adapter/MANIFEST.sha256
```

No arguments are required. Paths derive from the script, not the current
working directory. Temporary objects, linker scripts and test executables are
created under ignored work/ and removed afterward. `--write` regenerates the
two deterministic evidence snapshots. No target instructions are executed or
emulated; only the independently compiled Rust test and its decoder stub run.

behavior.rs tests 256 tag bytes × 16 output offsets × four canaries = 16,384
cases, checking all 80 output/guard bytes, unchanged reader input and returned
pointer. The success stub deliberately leaves inactive temporary fields
uninitialized. Seventy-four one-byte corruptions, truncation and extension must
fail the unmasked complete-body comparison. A separately compiled tag-17 mutant
must fail the behavior test (first failing tag 17, before any tag-18 input).
These 77 controls do not rely on whole-image digest rejection.

`make doctor verify` passed on the fetched base. Exact focused command results
and the baseline log digest/tail are in offline.log. Full suite/catalogue remain
assigned to the coordinator. No inventory or literal analysis changed;
`make reproduce` is not applicable to this instruction-only comparison.

## Assumptions and remaining gaps

The adapter requires valid writable output storage, an initialized decoder tag,
valid reader state, a conforming SysV call and nonaliasing temporary storage.
The source retains payload padding as MaybeUninit; tests observe only initialized
fixtures. Ownership transfer is inferred from the preceding decoder packet;
this function alone just moves bits. Native source types, all caller bindings,
callee reconstruction, exception propagation, allocator/refcount behavior,
end-to-end wire equivalence and whole-ELF identity remain open. The normal CFG
includes a returning helper assumption and does not model callee unwinding.

Next: reconstruct the enclosing `0x4fbad90` decoder's result publication and
allocation-error exits against its complete FDE, with its helper closure and
LSDA accounted for. No full-scope completion credit is requested here.
