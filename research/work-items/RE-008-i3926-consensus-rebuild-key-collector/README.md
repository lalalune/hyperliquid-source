# RE-008 #3926: execution-history key collector and unwind publication

Component allocation: consensus. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Inspected source base: `28db14324bba70fec04fd2692ad2adbec7958044`.
Independently authored MIT Rust, static target inspection only. No gate changes.

## New boundary

This packet recovers the complete 144-byte function at original ELF VA
`0x2506ac0..0x2506b50`, including its cleanup landing pad. The prior
`RE-008-node115-history-nested-key-projection` describes its copy loop but supplies
no compiler comparison or unwind-publication test. The registered window shards
at the inspected base contain no comparison starting at this function. They do
cover the next-key dependency at `0x2387b20`; its precise record, the empty seed
catalogue and the consensus allocation record are retained in focused-records.json.
The question catalogue has stale ownership context and was not treated as a claim
ledger. The previous worker's row-comparator packet is deliberately not repeated.
Only this new evidence directory is authored.

## Observations versus interpretation

`observations.json` binds original bytes, actual .eh_frame FDE offsets/extents,
compiler bytes and local CFG edges. `target.txt` is the complete 144-byte function
disassembly, not a whole-node dump. `compiler.txt` preserves the unlinked compiler
output and both relocation records. Coordinates are original ELF virtual addresses;
FDE offsets are relative to .eh_frame as printed by GNU readelf.

The history projection helper at `0x22bad90` calls this collector directly at
`0x22bae2d`; replay validates the call bytes and destination, plus both complete
FDE bounds. The collector copies all 72 bytes of its first argument onto its
stack. Its second argument supplies a length pointer at +0, initial index at +8,
and allocation pointer at +16. It starts writing at allocation + 20*initial_index.
At `0x2506b13` it calls `0x2387b20` with the local cursor. A null return ends the
loop. Each nonnull return supplies exactly sixteen plus four copied bytes; only
then does the initialized count increment and the destination advance twenty bytes.
The caller's input cursor is unchanged.

Normal exit stores the count through the saved pointer at `0x2506b36`. The cleanup
landing pad at `0x2506b45` makes the same store before calling `_Unwind_Resume`
through `0x63f0a50`. Replay resolves that PLT jump to an R_X86_64_JUMP_SLOT relocation
named `_Unwind_Resume`. Publishing the initialized prefix during unwinding is the
newly tested semantic boundary. There are no other calls in this FDE. The
conditional exit and loop backedge target decoded instruction boundaries.

`collect_history_keys` is an inferred descriptive name. Consensus ownership is
call-path allocation through the execution-history producer, not proof that this
monomorphization originated in a private consensus source file. The Rust shape is
compatible with a collection-extension helper. No original source name is claimed.

## Independent Rust and compiler comparison

collector.rs is compiled directly, without a new crate or dependency graph:

```
rustc --edition=2021 --crate-type=lib --emit=obj -C opt-level=3 \
  -C panic=unwind -C relocation-model=static <packet>/collector.rs -o <temporary>/collector.o
```

Pinned compiler: rustc 1.95.0 (59807616e 2026-04-14). The Rust function copies the
cursor and uses a Drop guard to publish the count on both exits. It uses Rust
pointer copying, not assembly or original machine-code transplantation. The only
external declaration is the unresolved next-key helper, with C-unwind ABI to
permit the observed unwind edge. Local tests implement that symbol using a
fixture iterator; this is not a recovered helper or target execution.

Both repeat builds produce the pinned 144-byte section. Raw equality is
**137/144** bytes. Applying exactly two R_X86_64_PLT32 relocations yields
**144/144** equality over the complete FDE:

| Operand offset | Compiler symbol | Addend | Original target |
| --- | --- | --- | --- |
| 0x54 | next_key | -4 | 0x2387b20 |
| 0x8c | _Unwind_Resume | -4 | 0x63f0a50 |

There are no masks, truncation, padding, literal edits or additional body fixups.
Relocations use S+A-P with the compiled section placed at the original start.
The next-key destination is checked against its FDE and focused existing record;
its internal behavior remains an external premise of this recovery. Whole-node
link placement, native unwind tables/personality/LSDA and helper implementation
closure are not asserted by text equality.

## Reproduce and controls

From repository root, with the authenticated artifact present:

```
python3 research/work-items/RE-008-i3926-consensus-rebuild-key-collector/replay.py
python3 -O research/work-items/RE-008-i3926-consensus-rebuild-key-collector/replay.py
```

No required arguments. Python 3, pyelftools, Capstone, GNU readelf and rustc 1.95.0
are required. Builds are sequential, below the two-job limit. Only authored Rust
test executables run. The target is read, decoded and hashed, never executed.
The replay checks MANIFEST.sha256 before processing inputs and uses explicit
exceptions rather than assertions, so Python optimization does not remove checks.

The three Rust tests pass at optimization levels 0 and 3. They cover 99 normal
fixtures (lengths 0..32, initial indices 0/1/7) and 975 unwind fixtures (lengths
0..24, every failure point including the exhaustion call, the same initial
indices). They check all twenty copied bytes, nonzero initial indices, unchanged
input cursor, untouched prefix/tail canaries, delayed publication and exact
initialized length after unwinding. The safe fixtures provide enough storage
and valid nonaliasing pointers; corrupt pointers and impossible capacities are
outside the unsafe native function's domain and are never executed.

144 individual body-byte corruptions, two wrong call-target bindings and both
shorter/longer extent controls are rejected. These validate the comparator rather
than establishing native runtime behavior. Two compiled Rust mutants must fail
the relevant tests: withholding publication only during unwind, and copying only
nineteen bytes. Offline test logs record their rejection.

## Validation and gaps

`make doctor verify` passed before the increment; its verbose log is under
work/w10/baseline.log. Final verification, two isolated-path replays and manifest
checks are recorded in validation.txt. Full suite/catalogue are coordinator-owned.
No inventory or literal analysis was changed or interpreted; make reproduce was
not needed for this function/body comparison. No shared registry is modified.

This is one complete function-body comparison, not full producer, consensus or
whole-ELF identity. Allocation, invalid-pointer behavior, native unwind metadata,
snapshot lifetime and the rest of `0x22bad90` remain open. A next bounded question
is compiler recovery of that enclosing allocation/sort/tree-construction helper,
with its cleanup ownership and allocator bindings accounted for separately.
