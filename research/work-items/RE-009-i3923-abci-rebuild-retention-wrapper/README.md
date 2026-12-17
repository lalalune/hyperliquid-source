# RE-009 #3923: compiler recovery of raw and mixed history retention wrappers

- Component: abci. Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source revision: `b7afab26968638c5f50e58fd5f8796fe725a398a`.
- Result: one independently authored Rust wrapper reproduces the complete
  non-relocation instruction stream of both native instances. This is a bounded
  compiler comparison, **not full linked identity** or a gate change.

## Gap and prior work

The raw-history-retention and mixed-root-history-replacement packets establish
the logical retention policy. The executed-rows packet already covers the
74-byte reverse iterator; location-order-link already covers the 693-byte tree
iterator. Those helpers receive **zero new credit** here. The full, shard-expanded
registry at the revision above contains no window overlapping either wrapper.

This packet closes the missing whole-wrapper compiler comparison, including the
normal and unwind replacement stores. It does not rediscover the keep-50 policy,
copy inferred source, or modify the production logical-history API.

The resumed review of main is recorded in overlap.json; check_overlap.py expands
all registry shards and rejects any overlap. The seed catalogue has no inferred
address seeds; this work uses the authenticated FDE records and the prior
abci-checkpoint-execution, history-split-off and executed-rows packets.

## Original observations and reconstruction

All addresses are ELF virtual addresses; file offsets are in comparison.json.
The original FDEs are 0x5a03fa0..0x5a046ec and 0x5a046f0..0x5a04e3c,
1,868 bytes each, excluding the four inter-function int3 bytes. Full instruction
decoding and internal branch destinations are checked, not just unwind starts.

Actual callers are 0x5a07fe5 -> 0x5a03fa0 and 0x5a08ac7 -> 0x5a046f0;
their containing FDEs and instruction bytes are recorded. Both wrappers insert
first, test post-insertion count against 51, obtain the fiftieth reverse row,
copy its key, split at that key, drop the old descriptor, and install the suffix.
Seven reverse steps are inlined with tree calls; 43 more call the hybrid step.
The assignment landing pad also installs the returned descriptor before resuming
unwinding. This is not a recoverable-error return from a failed split.

The Rust probe reuses the repository's MIT L1Map and allocator adapter by path.
Its own reverse iterator, split wrapper, cutoff selection and publication code
are independently authored from these established operations. Names are local
inferences. The explicit tree_back boundary is a compiler-shape hypothesis,
not a recovered original source annotation or crate graph.

| Native instance | Raw equal bytes | Equal outside compiler RELA fields | Fields | Equal after placement |
| --- | ---: | ---: | ---: | ---: |
| raw 0x5a03fa0 | 1,650/1,868 | 1,648/1,648 | 55 | 1,868/1,868 |
| mixed 0x5a046f0 | 1,650/1,868 | 1,648/1,648 | 55 | 1,868/1,868 |

There is **one source body**, not two independent reconstructions or 3,736
unique source bytes. compiler.bin is the untouched compiler body. Every excluded
field is a four-byte compiler ELF relocation. Stack displacements, branches,
instructions and immediates are never masked. Placement is computed from
explicitly checked native destinations; it is not a prediction of link addresses,
a source build of the node, or executable byte transplantation.

## Call-target and helper limits

comparison.json binds every field, including 43 hybrid-step calls, seven tree
calls, insert, split, tree drop, allocator and unwinder. The raw/mixed insertion
destinations are 0x4dd45c0/0x4dce8b0 and split destinations
0x4de5ad0/0x4de4a60. Those compiled probe bodies are not compared here.
The allocator slot 0x64df4a0 resolves to 0x635de30. The unwind PLT entry
0x63f0a50 uses slot 0x64ee178.

The source tree_back is a five-byte tail-jump bridge to the compiler's B-tree
reverse iterator, whereas the native calls directly reach 0x514dc20. This extra
boundary remains an explicit helper-identity gap. The existing 74-byte hybrid
body is rechecked, but its tree operand shares this gap. No LSDA, allocator,
panic/unwinder body, full dependency, complete linked image or whole-ELF match
is claimed. Native allocation failure and captured-node execution are untested.

## Controls and replay

Two fresh serial builds produce identical wrapper bytes and relocation lists.
Four independently compiled controls are retained in the report:

- Keeping the borrowed cutoff temporary alive gives the same 1,868-byte extent
  but eight different stack displacements; wrapper-negative.bin preserves it.
- Selecting rank 49 produces 1,849 bytes and is rejected.
- Delaying trimming to count 52 changes an unmasked immediate and is rejected.
- A forward tree bridge passes wrapper-only masking but fails the callee-symbol
  check. This demonstrates why the raw mask alone cannot establish identity.

Each native instance rejects an opcode mutation and an added byte. All 55
operand mutations per instance pass masking but fail destination readback.
Three new Rust tests cover tree boundaries through 1,024 rows, empty/exhausted
and alternating iteration, flat ring rotation, and retained/replaced/out-of-order
keys including u64::MAX. Two existing L1Map tests also run. These exercise authored
Rust against logical fixtures, never captured target code.

From the repository root:

```sh
python3 -B research/work-items/RE-009-i3923-abci-rebuild-retention-wrapper/replay.py --out work/retention-wrapper-replay
python3 research/work-items/RE-009-i3923-abci-rebuild-retention-wrapper/check_overlap.py
(cd research/work-items/RE-009-i3923-abci-rebuild-retention-wrapper && sha256sum -c MANIFEST.sha256)
```

The replay uses rustc 1.95.0 (LLVM 22.1.2), opt-level 3, overflow checks,
ThinLTO and eight codegen units, with one compiler invocation at a time.
Capstone 5.0.7 and pyelftools 0.33 are recorded. It builds only local MIT Rust;
there are no downloads, linked captured code, services, keys or chain actions.
Source hashes, original FDE records, exact compiler flags and compact native
output are retained. make doctor verify and make reproduce results are in
offline.log; full suite/catalogue verification remains with the coordinator.

Next question: eliminate the tree bridge and independently close the insert,
split and destruction dependencies under one compatible build profile.
