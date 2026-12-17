# RE-012 #3927: complete pending writer cleanup

Component: node-runtime. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `432db8c9373b55616a0158da5f6b7e5af638032c` (fetched before the clean branch switch).
Independent MIT Rust: `src/node-runtime/src/writer_pending.rs`, exported by
that existing crate. No dependencies or acceptance gates changed.

## Gap and scope

The earlier runtime-high-writer-cleanup packet matched the recursive Branch
and Entry callees but explicitly retained a failed 238-byte outer candidate.
This increment implements that unresolved outer helper's entire local behavior
at `0x5a55220..0x5a5531e`, the higher-address of its two writer cleanup copies.
The prior allocator, driver-release and Rayon callees already have registered
comparisons; they are not new work. `git log --all`, the component and empty
seed catalogue, sharded comparisons and current runtime sources were checked.
No registered window or Rust implementation for this complete body was found.
The earlier Branch/Entry work is reused only as helper attribution, not counted
again. The lower-address copy is outside this implementation's proof.
The pre-commit fetch reached `bbd8cc95f37f919e20dd2ab3cdd61108fdebb468`; its newly integrated
connect-cancellation recovery, runtime changes and five changed comparison
shards do not overlap this helper or the edited source files.

## Observations

All addresses are linked ELF VAs; this text's file offset is VA minus 4096.
The actual FDE is 254 bytes, decoded into 76 instructions including two padding
NOPs. The caller FDE `0x5a3b560..0x5a3b699` calls this helper at `0x5a3b636`.
`instructions.txt` retains the complete bounded disassembly with original bytes.
`results.json` records FDEs, the caller bytes, LSDA bytes/decoded call sites,
GOT destinations, callee hashes and comparison receipts.

* A signed-negative capacity at +0 skips all storage. Otherwise +8 is the base
  and +16 the number of entries. Entry stride is 296 bytes.
* Each entry's optional capacity at +168 skips release for zero or exactly
  `0x8000000000000000`. Every other raw value calls the allocator with pointer
  +176, capacity times 32, and flags zero. The recursive Branch helper at
  `0x5b1e430` then receives the entry's base address.
* On Branch unwind, LSDA sends control to `0x5a552d7`. The loop's already
  advanced pointer and decremented count ensure cleanup starts at the NEXT
  entry. Each remaining entry goes through complete Entry drop `0x5b1f0d0`.
* If one of those Entry drops unwinds, LSDA reaches `0x5a55318`, invoking
  `panic_in_cleanup` without releasing the outer allocation or resuming the
  first unwind. Otherwise the original unwind token is preserved and resumed.
* Both successful traversal and a single unwind release the outer allocation
  iff capacity is nonzero, with size capacity times 296 and flags zero.
  Multiplications and address increments retain machine-width wrapping.
* GOT `0x64df4a0` resolves to allocator `0x635de30`; GOT `0x64df4c0` resolves
  to termination helper `0x1680cab`. The resume call resolves to the
  `_Unwind_Resume` PLT import at `0x63f0a50`.

The names and original source types remain inferred. Negative capacities other
than the observed sentinel, wrapping addresses and oversized capacities are
predicate controls, not claims of valid native allocation layouts.

## Implementation and validation

`release` is a safe Rust effect implementation with opaque addresses and a
borrowed slice describing initialized records. Its Cleanup trait separates
non-unwinding deallocation from the two potentially unwinding drop helpers.
Synthetic `Err(u64)` represents the native unwind token; Abort records a double
unwind. It does not catch panics or free actual native storage. Callee internals
remain separate contracts; native Rust unwind ABI and ownership integration
are not claimed by this interface.

The replay authenticates the full artifact, then interprets the complete local
instruction stream and LSDA using byte-addressed memory and actual GOT values.
Unexpected memory reads fail. Caller-saved registers are clobbered at helper
returns. Prologue/epilogue preservation is abstracted; captured instructions
are never executed. Only independently authored Rust runs.

Fresh rustc builds at opt levels 0 and 3 each agree with 13,734 cases, comparing
every callback's order, pointer/size and final unwind/termination token.
All 74 non-padding instructions and both sides of all seven conditional branches
are covered. Controls include empty through four-entry lists, mixed inner
capacities, signed and multiplication boundaries, wrapping addresses, every
first-fault position and all remaining-entry second-fault positions. Eight
instruction mutations and two LSDA mutations have distinguishing witnesses.
The original target is unchanged. The first development formatting check
caught a missing pair of cast parentheses; the first mutation run caught a
misaligned mutation-site offset. A saved-result replay also exposed tuple/list JSON representation differences;
comparison now canonicalizes both sides through JSON. All were fixed before
the final replay.

No byte-equality metric or normalization masks are asserted: the implementation
has a logical interface, not the target's ABI. The original unmatched native
candidate remains a negative result in its original packet.

## Reproduce

From repository root, offline, with the installed pinned Rust 1.95.0 and Python
Capstone/pyelftools environment (exact rustc and Capstone versions in results):

```sh
make doctor verify > work/re012-round8-doctor-verify.log 2>&1
python3 research/work-items/RE-012-i3927-node-runtime-rebuild-writer-pending/replay.py
CARGO_BUILD_JOBS=2 cargo check --offline --locked --manifest-path src/node-runtime/Cargo.toml
rustfmt --edition 2024 --check src/node-runtime/src/writer_pending.rs research/work-items/RE-012-i3927-node-runtime-rebuild-writer-pending/probe.rs
git diff --check
```

Replay resolves paths from its own file, creates fresh compiler output under
ignored work/, and checks committed results without rewriting tracked files.
No absolute checkout path is required. `verification.txt` contains compact
receipts; verbose build/verification logs remain in work/. The coordinator owns
full-suite/catalogue checks. No inventory or literal interpretation changed,
so `make reproduce` does not apply. No target execution or live resources.

Next question: compose this cleanup with native typed writer ownership and the
already compared Branch/Entry drop implementation, then reproduce the complete
254-byte compiler body and exception metadata. Full node-runtime identity and
integrated startup/gossip behavior remain outside this bounded result.
