# RE-012 #3927: native pending-writer cleanup comparison

Component: node-runtime. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `bbd8cc95f37f919e20dd2ab3cdd61108fdebb468`.
Independent MIT Rust compiler experiment; no production crate or gate changes.

## Gap and scope

The earlier `RE-012-node115-runtime-high-writer-cleanup` packet retained an
unmatched outer enum destructor. Worker12 commit `ed3b5d3c8` subsequently proved
a logical callback implementation, but explicitly left native compiled behavior
and layout open. This increment compares an actual Rust-owned native vector
destructor, including its compiler-produced local exception paths, against the
complete target body. It does not repeat the callback implementation.

The component registry, empty seed catalogue, sharded comparisons, recent own
branch and fetched main were inspected. The Branch/Entry comparisons already
exist and are revalidated only as dependencies, not claimed as new coverage.
The packet uses the MIT layout hypotheses from the earlier writer packet and
adapts the worker12 static interpreter with NEG/JO/JAE and source-ELF support.
No unlicensed inferred source, copied target code, or new top-level crate.

## Observations and native candidate

ELF VAs: target FDE `[0x5a55220,0x5a5531e)`, 254 bytes; file offset is VA minus
0x1000. The writer FDE `[0x5a3b560,0x5a3b699)` calls it at `0x5a3b636`.
`instructions.txt` retains both bounded bodies with original addresses and bytes.
`results.json` retains hashes, FDE/CFI, LSDA, source linker relocations and target
call/GOT bindings. Source addresses are linked experiment addresses, not node VAs.

The native candidate reads the outer signed capacity before forming an owned
Vec. Negative values skip all storage. Otherwise it moves the vector and lets
Rust drop its 296-byte entries and allocation. Entry has an optional 32-byte
chunk vector at +168 and a 168-byte recursive Branch at +0. Tests independently
check those sizes/offsets and the compiler's three-word Vec layout.

The target's separate inner capacity comparisons against zero and signed minimum
compile to NEG/JO/JAE in the candidate. These select the same raw bit patterns,
including noncanonical negative values other than the sentinel. Cleanup advances
to the next entry after a Branch unwind, invokes Entry drop for remaining entries,
releases the outer allocation, and resumes the original exception. A second
unwind terminates before outer deallocation. The complete compiled LSDA, rather
than a handwritten cleanup algorithm, determines the source's exception paths.

Seven source relocation operands bind to the corresponding target references:
three allocator references, Branch, Entry, unwind resume, and termination.
GOT references resolve through RELATIVE entries; resume resolves through its
PLT/JUMP_SLOT import. Branch and Entry complete bodies are rechecked using the
prior relocation-qualified comparator. Allocator and termination are identity
bindings only; their internals are not newly proved.

## Reproduce and results

From repository root, offline Linux x86-64 with pinned Rust 1.95.0, Capstone and
pyelftools:

```sh
python3 research/work-items/RE-012-i3927-node-runtime-rebuild-writer-native/replay.py
rustfmt --edition 2024 --check research/work-items/RE-012-i3927-node-runtime-rebuild-writer-native/native.rs research/work-items/RE-012-i3927-node-runtime-rebuild-writer-native/model/src/main.rs
git diff --check
```

Replay builds the native candidate twice with distinct metadata, ThinLTO,
opt-level 3, overflow checks, emitted linker relocations and at most two jobs.
Repository paths are remapped to `/node115`; there is no checkout-location
requirement. Real pinned jemalloc dependencies and Cargo.lock are reused from
the earlier licensed model. Outputs go under ignored `work/re012-nine/`.
`--record` explicitly refreshes the packet; ordinary replay checks saved results.
The standalone `native.rs` retains the earlier no-LTO negative experiment with
an allocation-failing allocator shim; it is never used as a runtime allocator.

Both complete linked instruction bodies agree on 13,734 synthetic static cases.
Inputs include zero through four entries, empty allocations, signed/capacity
multiplication boundaries, mixed optional buffers, wrapping addresses, every
first-fault position and subsequent second-fault positions. All non-padding
instructions and both sides of all seven conditional branches are reached in
each body. Branch inversions and LSDA landing-pad removal must have distinguishing
witnesses. Digest corruption and truncation are rejected. Native layout tests
execute only authored Rust with locally allocated vectors or negative-tag raw
storage. Neither captured binary is executed.

The final candidate is **238 bytes versus 254**. No raw equality, aligned-byte
percentage, normalization mask, registered window or full identity is claimed.
The earlier standalone builds were 222/238 bytes, the first linked in-place
candidate was 242 bytes, and moving the owned vector produced the retained
238-byte candidate. These are negative code-generation results, not discarded
successful proofs. Initial checker runs caught a MOV-versus-CALL GOT validation
assumption and an incorrect handwritten caller displacement; both were corrected
using the actual instruction operands before validation. Saved-report replay also
caught tuple/list JSON representation differences; comparison canonicalizes through
JSON before equality and subsequently passes.

## Limits

Static helper contracts are non-unwinding deallocation and opaque Branch/Entry
calls with scripted faults; caller-saved registers are clobbered. Stack saves
and restores are abstracted, so native unwind ABI correctness is not proved.
Synthetic invalid capacities and wrapped pointers test machine predicates, not
valid Rust allocations. Typed Rust requires valid exclusive ownership after the
signed gate; the original enum type and live-state validity remain unknown.
Compiler source/target code, register allocation and CFI/LSDA encoding differ.
Whole-ELF placement, allocator closure, runtime integration and full node-runtime
identity remain open. Next: recover the original outer state type and compilation
context needed to reproduce the full 254-byte body without changing semantics.

Validation: `make doctor verify` passed before edits, authenticating the target,
39 imported files and 10,117 evidence manifests. Doctor still reports exact
rebuild readiness false. Focused no-argument replay, release native-layout test,
rustfmt and diff checks passed; compact receipts are in `verification.txt`.
No inventory or literal analysis changed, so `make reproduce` is not applicable.
The coordinator retains full-suite/catalogue responsibility. No shared files or
acceptance gates changed.

Pre-commit fetch succeeded at `6452b6f1a5bd12de37923d34680481938e7dae4d`.
Earlier concurrent fetch retries failed on `.git/shallow.lock`; the lock was
left untouched. The successful later fetch and focused main-tree diff found
no changes to this packet or its reused writer comparison. No merge/rebase/push.

## Cross-root replay of the native comparison

Two different source roots produced the same current writer layout, which
differs from the archived layout. The [link receipt](link-replay.json)
contains both fresh run digests, the emitted source displacements and
the unmodified new bodies. The old and new source sizes remain 238 bytes.
The node FDE remains 254 bytes. No bytes of this unequal pair are masked
or counted as a match.

| Source binding | Archived | Both fresh roots |
| --- | ---: | ---: |
| Deallocator GOT slot | 748200 | 747720 |
| Deallocator function | 450096 | 450016 |
| Resume PLT stub | 713808 | 713312 |
| Panic GOT slot | 748488 | 748008 |
| Branch FDE | 101620 | 101592 |
| Branch CIE | 95980 | 95952 |

The Branch FDE and CIE moved together by 28 bytes. The FDE extent,
CFI instructions, LSDA address and bytes are unchanged. Other movement
of these two records fails the replay. The live code checks the exact
ELF relocation symbols, relative GOT entries and the jump-slot import
at the actual PLT stub. The original checks on target instructions,
source and target call roles, paths, branches, unwinding and helper
comparisons are still required.

[The replay](native_links.py) authenticates the published results and
disassembly by SHA-256. It decodes the archived source bytes and
independently checks all 13,734 cases using the archived slot bindings
and landing pads. Each live link is checked against all seven writer,
eleven Branch and four Entry displacements. All 22 displacement
mutations and 507 other single-byte mutations must be detected.

The original linked ELF and standalone helper slices were not published.
The archived parent identifies the old Branch, Entry, deallocator,
panic and resume operands. Re-encoding **only the fresh source helpers'
link fields** using those addresses recovers both archived full helper
hashes and both complete historical comparisons. These reconstructions
in the receipt are explicitly labelled. No target bytes enter that
operation. The current helper comparisons use untouched live bytes.
The old GOT contents cannot be independently reread without that ELF.

For either ordinary or `--record` replay the published files now stay
immutable. New reports, instruction listings, compiler outputs and
per-link details go to a fresh ignored `work/re012-nine/replay-*`
directory. Both metadata variants compile there. The authored source
layout tests run offline. The captured node is only read as data.
