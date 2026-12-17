# RE-004 #3913: alternate fee jobs, result ABI and replacement ownership

- Component: fees, through Rayon job/registry support; worker 27.
- Sole target: Linux x86-64 node #115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Base: 9c5f02d16f17f98baf318d889a5129c9e21aa1da. One successful fetch inspected
  origin/main a3b36188d87ce1d2586de20425b261b58850664f; no merge or rebase.
- New question: what does the previously opaque alternate join helper return,
  and what does its replacement cleanup actually own?
- Observations: decoded instructions, FDE bounds, LSDA call-site ranges, data
  relocations. Inferences: job/result/payload names. No exact upstream version,
  complete scheduler, allocator or exception-runtime identity claimed.

The prior split-tls packet explicitly left callbacks 0x3717010 and 0x371c310
through 0x35cac10 open. The unified fees inventory includes adapter 0x3ebfdb0
but not these four helper FDEs. The digest-bound seed catalogue has no reference
address seeds. Searches of local and fetched-main Markdown found no existing
recovery of the three alternate-path addresses. Main's fee-related changes
were serialization evidence and the prior packet difference; they do not close
this question. No shared source, inventory, registry or gate is changed.

## Concrete result and original evidence

All coordinates are original ELF virtual addresses, with exclusive ends.
The four FDEs decode completely (2,901 bytes); no linear padding is used to
invent their ends. observations.json retains full-body hashes, 113 decoded
call/branch edges (including indirect tail jumps), four LSDA tables and four
relocation-decoded source Locations. selected.tsv contains only selected
original bytes, not whole disassembly dumps.

| FDE | Role established here |
| --- | --- |
| 0x35cac10..0x35cb143 | constructs a 64-byte pair from classifier child results |
| 0x36d6d40..0x36d6e29 | releases the previously stored job result |
| 0x3717010..0x37172ec | alternate callback, closure begins at context +0x40 |
| 0x371c310..0x371c56d | alternate callback, closure begins at context +0x48 |

The callbacks copy 0xc8 closure bytes to their stacks, consuming the byte
at context +0x100 / +0x108 by replacing it with sentinel 2. Old sentinel 2
branches to a failure block. Both load fs:[-0x488], reject zero TLS, and pass
(out, copied closure, TLS) to 0x35cac10. Registry source Locations resolve to
z_vendor/rayon-core/src/registry.rs:546:17 and :521:21 respectively.
The helper also refers to job.rs:230:32 and sleep/counters.rs:258:9.
These are dependency-ownership witnesses, not first-party fee byte credit.

Inside 0x35cac10, the first closure portion is installed in a stack job with
word 3 at rsp+0x48 and callback 0x371fb10. The direct classifier adapter call
at 0x35cae35 uses edx=1, unlike the earlier local join's edx=0. Its 32-byte
result is saved, then written to out[0..32]. The other child's 32 bytes are
written to out[32..64]. There are two distinct paths:

- A returned work item is recognized as this job only if BOTH callback and
  context match (XOR/XOR/OR at 0x35caed9..0x35caee8). Other nonnull callbacks
  are called indirectly. A matching item copies 0xa8 job bytes and invokes
  0x35c6260 with edx=1; its result becomes the second 32 bytes.
- The completed-job path classifies the first job word using unsigned
  subtraction: words below 3 select class 1; otherwise class = word - 3.
  Class 1 copies the second result, class 2 calls relocation slot 0x64e6ca0
  -> 0x5bbebc0, and other classes enter the job.rs failure path.
  Thus word 3 is not a completed pair, and word 5 is not a fee-record tag.

Both callbacks call 0x36d6d40(context) BEFORE writing the new 64 bytes at
context[0..64]. LSDA tables associate helper call 0x371712a with landing
0x37172a7 and call 0x371c42c with landing 0x371c528. Those blocks call
slot 0x64dfe88 -> 0x5bb19f0, store its rax/rdx pair, set outer word 5,
and join the same cleanup-and-replacement path. This establishes the
exceptional result construction edge. The LSDA action indices are retained
opaque: personality selection and catch-runtime semantics are still open.
The stored trailing bytes on this exceptional path are not established as
initialized/meaningful; the cleanup's indirect branch does not inspect them.

## Cleanup contract (requests, not allocator implementation)

For 0x36d6d40 the outer word is read as u64. Word 3 returns without cleanup;
0, 1, 2 and 4 enter pair cleanup; other words enter indirect payload cleanup.
Only observed/valid runtime tags should be reconstructed as actual variants;
large words in tests are arithmetic controls, not admitted enum states.

On the pair path, each 32-byte record's tag is compared as a DWORD against 2.
Record one requests release iff low32(word0) != 2 and word1 != 0;
record two iff low32(word4) != 2 and word5 != 0. Requests use respectively
(word2, word1, 0) and (word6, word5, 0). The latter is a tail jump.
In particular outer tag 2 skips only record one, whereas outer tag 3 skips
the entire pair. Widening record two's tag comparison changes the contract.

On the indirect path, +8 is the data argument and +16 is a table pointer.
The table's first word is conditionally called, its +8 is the release size,
and +16 supplies alignment. A zero size suppresses release. Otherwise edx
is trailing_zeros(alignment) if alignment > size OR alignment >= 17,
and zero otherwise. Every release uses slot 0x64df4a0 -> 0x635de30.
LSDA connects the indirect destructor call at 0x36d6dbd to 0x36d6df4,
where the same size/alignment release computation precedes _Unwind_Resume.
The target of the release slot, vtable provenance and all allocator effects
remain unresolved; this is ownership/request ABI evidence.

## Replay, implementation and limits

From repository root, on Linux with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e 2026-04-14):

```sh
python3 -B research/work-items/RE-004-i3913-fees-ownership-job-result/check.py
rustc --edition=2021 --test research/work-items/RE-004-i3913-fees-ownership-job-result/result_model.rs -o work/worker27-result-model-tests
work/worker27-result-model-tests
(cd research/work-items/RE-004-i3913-fees-ownership-job-result && sha256sum -c MANIFEST.sha256)
```

check.py authenticates the target, checks complete FDE decode, intra-FDE branch
boundaries, 64 typed instruction facts, the address-taken callback, release
relocation, and three LSDA call-to-landing associations. Eight actual
instruction-byte mutations must fail their typed assertions: migration flag,
outer subtraction constant, first/second tag, alignment threshold, both
consumption sentinels and exceptional tag. --write regenerates this packet's
observations and excerpts only. No captured code is executed or emulated.

result_model.rs is independently authored MIT Rust with no dependencies:
three tests cover outer tag boundaries, both zero-length cleanup controls,
32-bit tag truncation, and alignment/size boundaries. It models only branch
decisions observed here; it neither dereferences pointers nor calls an
allocator. The instruction evidence constrains the model manually; these
are not runtime differential tests or compiled-byte identity comparisons.
Raw/normalized compiled comparison, two-build reproducibility, helper/data
closure and whole-ELF identity are not measured; normalization masks are empty.

make doctor, make verify and make reproduce passed; full logs are under
work/worker27-follow-{doctor,verify,reproduce}.log. The focused replay is
preserved in offline.log. A local-controller heredoc hit ENOSPC before remote
execution; quoting the command as a single argument allowed the same remote
edit and checks to complete. No remote failure was bypassed.
Full suite/catalogue remains coordinator-owned. No gates requested.

Next: establish the action/type-table and catch/resume helper semantics,
and resolve completion notification 0x3716780 plus registry/latch helpers
before asserting scheduling, cancellation or cross-thread ownership closure.
