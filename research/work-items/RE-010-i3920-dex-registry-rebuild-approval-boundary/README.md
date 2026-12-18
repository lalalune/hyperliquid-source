# RE-010 #3920: approval lookup call-boundary recovery

Component: dex-registry. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The base commit and exact focused input records are in observations.json and
focused-inputs.json. Independent MIT Rust; no existing source is modified.

## New bounded result and overlap

The disabled-state writers, validator range and unwind work, and name-result
visitor are already covered. Within the registry scope, the prior approval
packet left the complete native function `0x4527670..0x4527821` unmatched:
its 610-byte Rust candidate inlined the tree search. This packet supplies a
separate 336-byte native-layout projection preserving both search boundaries,
and checks the raw byte domain and untouched output payload. It does not
rediscover the approval predicates or replace the prior 610-byte negative.
The selected function has no registered window in the inspected root/shards.
The owned inventory and state-index-ledger identify this as a registry-vector
operation, while most residual Location references belong to callers.

No registered source file or manifest dependency is modified. The new candidate
has only the Rust sysroot dependency. Three unresolved Rust-ABI functions are
explicit premises. The immutable focused inputs preserve the component entry,
exact inventory row, empty seed catalogue record and prior comparison sizes;
no whole mutable registry hash or historical git object is needed for replay.

## Observations and inference

All addresses are ELF virtual addresses. observations.json pins the complete
433-byte body, exact FDE (including its LSDA pointer), a caller window, Location
and dynamic relocation records. target.asm contains its complete disassembly.
Replay validates every decoded branch destination. The caller at `0x2c20853`
uses slot `0x64e7a90`, whose RELATIVE addend is `0x4527670`. The source Location
at `0x648b990` identifies the clearinghouse index operation. A source path alone
is not used as ownership proof; the vector argument and caller also matter.

Observed helper boundaries:

| Site | Destination | Candidate boundary |
| --- | --- | --- |
| 0x45276ad, 0x452780e | 0x44e0810 | error destruction, **not recovered** |
| 0x452772e | 0x35bea90 | tree_search, 32-byte result with miss low dword, node +8, index +24 |
| 0x4527758 | 0x455ada0 | ring_search, miss low bit and index in second return word |
| 0x45277fe | GOT 0x64df6a0 | bounds panic, replaced by no_dex boundary |
| 0x4527816 | 0x63f0a50 | unwind PLT edge, **not recovered** |
| 0x452781b | GOT 0x64df4c0 | cleanup termination, **not recovered** |

The inference is an approval table with tree/deque representations; names and
original Rust types remain unknown. The projection uses explicit 0x510-byte
rows, kind +0x378 and four table words at +0x408. It preserves the node+0xe8+2i
and ring+22i+20 loads. Pointer arithmetic assumes valid stable storage, valid
search results and valid ring invariants; wrapping operations reflect native
address arithmetic, not permission to dereference invalid memory.

The new tests cover all 256 loaded values (the earlier candidate modeled
Option<bool> only), all heads/indices for capacities 1..12, eight tree slots,
both reducing flags, missing entries, ring index equal to length, low-dword
versus whole-word tree misses, null tree, Main/absent-table short circuits,
empty descriptor and maximal index rejection. The tree values outside 0..2
are raw-memory observations, not valid Rust Option<bool> claims. An extra
allocated ring guard entry makes the deliberately wrong wrap mutant safe to
exercise. Error paths preserve the output class and trailing 109 bytes.

## Compiler comparison and replay

From repository root:

    python3 -B research/work-items/RE-010-i3920-dex-registry-rebuild-approval-boundary/replay.py
    (cd research/work-items/RE-010-i3920-dex-registry-rebuild-approval-boundary && sha256sum -c MANIFEST.sha256)

Requires rustc 1.95.0, Python, Capstone and pyelftools. No Cargo registry,
network, target execution or assembly implementation is used. Exact object
flags are in replay.py: edition 2021, opt-level 3, overflow checks enabled,
one CGU. Two builds must produce identical complete objects. Object function
bytes and all three real GOTPCREL relocations (tree_search, ring_search,
no_dex; addend -4) are retained in observations.json. No masks, padding,
truncation or target-derived relocation placement is applied.

**336 candidate bytes versus 433 target bytes: extent mismatch. Zero matching
complete native functions out of one attempted target.** The shorter candidate
omits native error-destructor and unwind paths, so the size reduction is not
identity progress. It establishes the explicit helper ABI projection and tests
the complete normal-path raw-memory contract. Target direct calls versus
candidate indirect GOT calls also remain different. No aligned-byte percentage
or whole-component denominator is claimed.

Replay authenticates #115 when the artifact exists at the expected repository-relative path.
For isolated copies it explicitly reports retained-fixture validation only.
It checks 336,896 value/wrap cases per debug/optimized build plus boundaries,
five behavioral mutants, and 433 one-byte fingerprint corruptions. Fingerprint
controls authenticate evidence; they do not establish target behavior.

## Results, failures and remaining gaps

Verification is recorded in offline.log and verification.log. A first test
compile failed because the bounds fixture omitted the reducing argument; this
was corrected before the reported passes. The compiler warns about a tree
fixture assignment observed through a raw pointer; that warning is retained.
An initial checked-integer address projection produced 419 bytes (retained in observations.json) and introduced overflow-panic calls
absent in the target; the final code uses wrapping address arithmetic under
valid-storage premises. Only authored Rust test executables run.

The native error union/destructor, actual search implementations, panic and
LSDA/unwind semantics, native register schedule, full ABI type identity,
authorization context and integration remain open. This packet does not prove
that this approval function reads disabled_state; it is a pivot within the
DEX registry scope, not another disabled-state transition claim. No gate or
shared catalogue change. Next: recover the real error type and destructor
boundary, then compare the full cleanup-bearing function again.
