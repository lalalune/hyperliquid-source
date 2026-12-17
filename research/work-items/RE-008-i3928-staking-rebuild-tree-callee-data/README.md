# RE-008 #3928: source-built epoch member iterator and diagnostic-data closure

Component: staking. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `bc64f4e3a1104f0d4855ff7e87d2c28838f1e4b3`. Fetched origin/main
`a3b36188d`; no intervening staking changes. All addresses are ELF VAs.

## Question and increment

The preceding epoch-search packet left the tree step as a five-byte wrapper.
This packet follows its **actual object relocation** into a freshly compiled
Rust iterator and resolves all four code relocations, the two associated
Location objects, their filename-pointer relocations, and the target panic
call slot. No target machine code is executed or copied into compiled objects.

The foundation Wave-20 packet already registers this dependency function;
its Location gate and linked-body comparison are prior evidence, not new
coverage. The new result is reproduction from the concrete staking probe
with its actual key/value types, explicit same-build wrapper/callee binding,
and a compact diagnostic-data replay rather than substitution of separately
mined bytes. The prior 16-CGU build fails the complete helper check (521 bytes).
At two CGUs the complete 553-byte helper matches outside its four relocations.
The caller has a retained extent mismatch. No additional coverage or gate claim.
The inspected catalogue has no inferred reference seeds.

## Reproduce

Run offline from this repository on Linux x86-64 with rustc 1.95.0, Python and
Capstone. Only freshly compiled Rust tests execute. No Cargo dependencies or
new crate are added; the existing independently authored MIT probe and search
replacement are reused by reference. Rust alloc/core retain their upstream
licenses. Input hashes, compiler version and flags are in comparison.json.

```sh
python3 research/work-items/RE-008-i3928-staking-rebuild-tree-callee-data/replay.py --out work/tree-callee-replay
cmp research/work-items/RE-008-i3928-staking-rebuild-tree-callee-data/comparison.json work/tree-callee-replay/comparison.json
```

Each replay compiles twice and requires identical results. It also rebuilds
the prior 16-CGU candidate and the backwards-iterator mutation. All builds
are sequential (at most two codegen units for the matching candidate).
Compilation uses the Rust sysroot normally; no captured byte substitution,
linker address forcing or relocation rewriting occurs. Generated objects,
source and complete mutation logs remain under work/.

## Observations

- Actual FDE `0x37c5530..0x37c5759`: 553 bytes. Raw equality is **537/553**;
  **537/537 outside relocations** agree. The sole masks are the actual four-byte
  object operands at offsets 526, 532, 541 and 547. Full decoding and every
  internal direct branch boundary are checked; original.txt retains the two
  bounded FDE disassemblies. No instruction or body padding is discarded.
- The two PC32/-4 LEA operands select `0x646ebd8` and `0x646aa60`. Both 24-byte
  compiler Location payloads match. Their R_X86_64_64/0 filename relocations
  resolve to the same 95-byte path as the target R_X86_64_RELATIVE entries:
  `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs`.
  Coordinates are **534:47** and **161:36**, respectively. The compiler filename
  symbol has one extra trailing zero; only the recorded slice length is used.
- Both GOTPCREL/-4 call operands resolve to slot `0x64df830`, whose dynamic
  relocation targets `0x1680c10..0x1680c29` (25-byte FDE). This helper moves the
  Location argument from RDI to RDX, loads the 43-byte Option unwrap message
  at `0x46e992`, and calls through slot `0x64df730` to `0x1680e60`.
  That downstream implementation remains unclosed here.
- The first Location edge follows failure to find a parent while advancing
  an exhausted node (`0x37c5630..0x37c563a`); the second follows the front-state
  discriminant check at `0x37c5541`. A zero remaining count returns before
  either state is inspected. These are observations of CFG and operands;
  malformed native iterators are never constructed or executed in the tests.
- The compiled `tree_step` is a five-byte tail jump whose PLT32/-4 relocation
  names this exact 553-byte definition. The source caller really references
  that wrapper. The original caller calls the iterator directly. The two-CGU
  source caller is **822 bytes versus 838**: no aligned-byte denominator or
  caller identity is claimed. The earlier 16-CGU caller result remains intact.

## Checks and boundaries

Two independent replays agree. Each runs 76,528 new key/value pointer and
payload comparisons over 224 schedules, lengths 0,1,2,10,11,12,13,63,64,65,
127,255,1024,4096, ascending/reverse insertion, deletion, front/back interleaving,
clones after partial traversal and repeated exhausted calls. The oracle is a
sorted integer deque plus references obtained by independent map lookup.
The prior 4,794 search and 18,900 caller comparisons also pass.

The real comparator rejects all 537 single-byte changes outside relocation
fields, all four redirected target operands, all four wrong object addends,
and eight changed filename/length/line/column payloads. A source change to
next_back fails both callee selection and the forward-order Rust test (exit
101). The prior 521-byte helper fails the complete-extent check. No captured
binary execution or emulation occurs. Original output is in offline.log.

## Limits and next step

Assume valid owned BTreeMaps and the pinned Rust ABI. Synthetic trees cover
ordinary leaf/internal transitions, not every possible height or allocation
failure. These tests validate compiler-source behavior; machine-code and
relocation checks supply the target grounding. Full unwind metadata, linker
placement, panic runtime, the extra wrapper, caller extent mismatch and
`0x36dae30` error destruction remain unresolved. The error drop in the reused
probe is still an opaque diagnostic placeholder. No production source changes,
shared registry edits or gates. Next recover the real error-destruction path
or remove the wrapper/caller-layout mismatch with a source-produced build.

Validation commands and exploratory mismatches are in validation.txt.
