# RE-010 #3924 · Display-name handler core

Can typed Rust reproduce the complete display-name core including the combined
iterator and input unwind cleanup? Yes outside relocation fields, for all three router copies. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial main bf0aa906413e5f939677e90712503e713629347f, rechecked on
fb70a31a1abb64d7b659372828a5ff54f225d06f.

The supplied #3924 action-dispatch scope remains valid technically. RE-010 in
docs/TASKS.md requires actual handler boundaries. The catalogue has no address
seeds. The display-wrapper packet covers the caller. The earlier
RE-010-i3924-action-dispatch-rebuild-core-ownership packet compared 719 bytes
against 860 and excluded unwinding. No overlapping interval appeared in
research/byte-windows.json or its shards at recheck. No local issue author
record was found, so lalalune authorship and live issue status are unverified.

## Observations

The wrapper FDE at 0x2392200 calls 0x2c76380 at 0x239228d. The callee FDE
at .eh_frame VA 0x118e130 spans [0x2c76380,0x2c766dc). Replay parses both
records directly and checks complete instruction decoding. Zero length leads
to 0x2dcd870. Above 20 and below 3 give 0xe2 and 0xe3 after excluding zero.
The scan reads state+0x3f88, uses 48-byte rows and two ranges or calls
0x23876e0. Equal lengths and equal bytes produce 0xe4. Exhaustion calls
0x2dbff30 with a copied 20-byte key and moved descriptor. Success writes
0x1a2. The cleanup at 0x2c766bd conditionally releases input and resumes
unwinding at 0x63f0a50.

## Reconstruction and limits

Independent MIT display.rs models this as VecDeque and BTreeMap behind one
iterator. Key by value, String storage, status output and the opaque state
prefix are ABI hypotheses. The helper contract requires the high-bit-only
absence sentinel or a valid String capacity bounded by isize::MAX, with a
valid owned pointer for positive capacities. The unchecked optimizer assertion
relies on this invariant. Release forwards zero as observed. Its allocator
semantics, erase/upsert implementations, tree helper identity, LSDA and
linked addresses are outside this comparison. The test substitutes exercise
ownership only. No captured code runs.

Result (2026-12-22): the complete STT_FUNC has 860 bytes, 822 raw-equal to
0x2c76380 unplaced. All 38 differing bytes lie in the 10 compiler relocation
fields (40 bytes); there is no difference outside them. replay.py resolves each
field in #115 and requires the destination named by its symbol: erase
0x2dcd870, tree advance 0x23876e0, upsert 0x2dbff30, _Unwind_Resume 0x63f0a50,
and the GOT slots 0x64df4a0 (release) and 0x64df9f8 (bcmp). The earlier
784/860 build returned early from the duplicate loop; the source now yields one
status code from a labelled block (`break 0xe4`), which gives the shared
`mov ax, code; mov [out], ax` tail the target uses.

Copies. The timed router copy 0x560d850 (callers: timed display wrapper
0x532ff90, timed set_display_name wrapper 0x5510610) equals the same compiled
body outside the same 10 fields (827/860 raw). Its erase, advance and upsert
calls reach other copies (0x4ddd750, 823 B; 0x5133d90, 538 B; 0x4dd1000,
1,934 B): the body is reused for a copy with different callees, so this row is
not a separate compilation. The recording copy 0x560d4f0 (callers 0x532fe80 and
0x55301a0) reads the names map at state+0x4af8, the known recording +0xb70
layout shift. replay.py compiles it from display.rs with the state prefix
grown from 2033 to 2399 words (display-recording.hex); it equals the target
outside the 10 fields (828/860 raw) with the timed callees.

Build: rustc 1.95.0, -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes and
the LLVM option -dse-memoryssa-scanlimit=0 (inherited from the first build;
without it the function is 844 bytes). This option is a local codegen choice,
not a recovered #115 build setting. The earlier
-simplifycfg-branch-fold-threshold=0 option made no difference and was
dropped. No normalization, padding edits or operand placement. Helper bodies,
LSDA contents and allocator semantics are outside this comparison; the
helper identities rest on the call destinations only. The three rows are in
candidate.json (a registry shard; two of them now use the placed bytes of
RE-010-i3924-action-dispatch-relocations-wave2). replay.py writes and checks its
own rows, before placement, in generated-candidate.json. RE-001-node115-copy-followup no longer lists
0x560d850 as rejected.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
GNU objdump 2.42, rustc 1.95.0 (59807616e). make doctor passed. make verify
initially failed on tools/elf_index.py and passed on synced main before
staging (14,220 manifests). Full integration checks are centralized.

Proof of change: offline.log gives hashes, calls, all raw differing offsets,
three rejected in-memory bit flips (length, call displacement, duplicate
status) and Rust test output. The test covers wrapped and tree scans, byte
lengths, replacement, deletion, missing values, transfer and erase panic.
Replay verifies retained outputs and builds sequentially from repository root.

```sh
make doctor
make verify
python3 research/work-items/RE-010-node115-m-action-dispatch-a/replay.py
sha256sum -c research/work-items/RE-010-node115-m-action-dispatch-a/MANIFEST.sha256
```

The compiler invocation in replay.py uses the following options to retain
iterator stores and separate conditional branches. These are local codegen
choices. Original build flags are unknown.

```sh
P=research/work-items/RE-010-node115-m-action-dispatch-a
mkdir -p work/m-action-dispatch-a
rustc +1.95.0 --edition=2024 -Ccodegen-units=1 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-dse-memoryssa-scanlimit=0 "$P/display.rs" --crate-type=bin --emit=obj -o work/m-action-dispatch-a/display.o
```
