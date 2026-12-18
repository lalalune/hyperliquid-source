# RE-005 #3912: complete proposal-category Rust candidate and native comparison

Component **action-wire**, encoding only. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision is pinned in inputs.json. Independent MIT Rust and Python.
No captured executable, emulator, network, signing, shared source or gate change.

## Increment and overlap

This packet builds a complete independent Rust candidate for the previously
unmatched category-field function **0x245a590..0x245a938**. It supplies a fresh
compiler comparison, relocation/table accounting, and tests of the native-shaped
writer and status-buffer interface. The comparison is **negative**: the default
Rust 1.95.0 optimized body is 724 bytes against 936 target bytes. It has seven
reserve calls against ten, and one table reference against two. Both complete
code and placed jump-table bytes differ. No window is registered or credited.

The prior governance-category-field packet and governance-codec crate already
recover successful wire bytes. Those observations and coverage are not new.
Their high-level append API does not expose the native status-buffer writes;
the candidate writes only status[0], preserving both trailing words. The prior
part-action-wire-06-proof compares the different quorum function, not this one.
The inspected catalogue/README records did not contain a category-field compiler
match. The seed record has no inferred addresses. scope.json pins the precise
action-wire component and seed records used, not a shared generated catalogue.
Queued work outside the supplied coordinator snapshot cannot be excluded.

Existing governance sources and their fixture dependencies are pinned by earlier
packets. This change neither edits nor imports them: candidate.rs is self-contained
inside the new packet, with no Cargo dependencies or new top-level crate.
The only replay dependencies from the repository are the two digest-pinned static
ELF/FDE readers. No earlier worker packet is restored.

## Observations and inference

Original ELF VAs are used throughout; target text file offsets equal VA minus
0x1000. Replay authenticates the entire artifact, parses real .eh_frame records,
checks executable section membership, and validates the complete function CFG:
229 instructions, all structurally reachable, ten direct reserve calls, four
jump-table destinations and a return. Calls are treated as returning; this is
not proof of allocation success or path feasibility.

observations.json preserves full-body/FDE hashes, compact raw instruction anchors,
all branch edges, the 16 raw table bytes and three independent caller sites.
Two proposal encoders call this function at 0x2407f92 and 0x241d626. A separate
quorum writer calls the reserve destination at 0x2459c48. All three enclosing
FDEs are checked and hashed. This supports action-wire ownership and reserve
role attribution; it does not recursively establish helper equivalence.

- RSI points to capacity/pointer/length at 0/8/16; mode byte +27 controls the
  optional a8/category key. DL is zero-extended before the table dispatch.
- Table 0x5ed144 contains signed offsets to 0x245a600, 0x245a6d1,
  0x245a64b and 0x245a68c for tags 0..3. Immediate stores encode accelerated,
  constitutional, ecosystem and electoral with fixstr markers ab/ae/a9/a9.
- Each key/name has independent marker and payload reserve paths. Calls target
  0x231e050 with current length, additional count, alignment one and size one.
  Their exact native call sites remain in observations.json.
- The join at 0x245a71e publishes length; 0x245a722 loads
  0x8000000000000004 and 0x245a72c stores only that word through RDI.
  There are no stores to status+8 or status+16 on normal return.
- Invalid category tags do not have a checked native fallback. Category's four
  Rust enum variants restrict the candidate to the observed domain; no invalid
  Rust enum is constructed. Every mode byte is tested as a predicate input,
  without claiming all values are produced by the original serializer.

The inferred Writer struct reproduces observed offsets on the pinned compiler;
Rust Vec layout is not a stable ABI guarantee. Allocation is supplied by the
current Rust standard library. Valid nonaliasing buffers, successful allocation
and conforming Vec invariants are assumed. Native allocator failures/unwinding
and malicious pointers are outside this comparison.

## Compiler comparison

replay.py makes two fresh object builds sequentially in separate directories:
Rust 1.95.0, edition 2021, opt-level 3, codegen-units 16, relocation-model pic.
The extracted code sections, relocation records and placed table bytes agree
between builds. candidate-code.hex preserves original compiler section bytes;
comparison.json retains exact lengths/hashes, every relocation and CFG edge.
This is section reproducibility, not whole-object or whole-program identity.

Seven R_X86_64_PLT32 calls are associated by compiler symbol role with reserve
0x231e050. One R_X86_64_PC32 code operand addresses the table at 0x5ed144.
Four compiler table relocations point to compiler-generated local block offsets.
All use S+A-P, with their original addends. No target operand, instruction,
constant or table entry is copied into compiler output. No masks are applied.
The compiler table cannot match because its destinations have different offsets.
Reserve implementation and its dependencies are not recursively compared.

Retained exploratory negatives: push(marker) with static relocation produced
639 bytes; extend_from_slice(marker) produced the retained 724-byte PIC body.
Opt-level 2 and 3 both produced 724 PIC bytes. Disabling LLVM common-instruction
hoisting produced 929 PIC bytes (and 920 static), still not the target extent.
Those options are not used by the proof or presented as recovered original flags.
Replacing inline(always) by inline produced the same 724-byte extent. A temporary
Rust enum return-shape experiment produced 730 bytes and was not adopted.
These observations suggest code-generation context matters; they do not identify
original source, compiler flags or an equivalent native return type.

## Replay and controls

From repository root, without arguments:

```sh
python3 research/work-items/RE-005-i3912-action-wire-rebuild-category-native/replay.py
sha256sum -c research/work-items/RE-005-i3912-action-wire-rebuild-category-native/MANIFEST.sha256
```

Requires Python 3, capstone 5.0.7, pyelftools and installed rustc +1.95.0.
No packages are downloaded. Only authored Rust probes run, at opt-level 0 and 3
with overflow checks enabled. Each compares **135,168 rows / 8,172,912 bytes**
against a manual oracle of the static field/status observations: all 256 modes,
four valid categories, prefix lengths 0/1/7/31, and 0..32 spare capacity bytes.
Rows compare output bytes, length, input config/mode preservation, status tag,
and both untouched status words. Capacity growth is exercised, but exact native
allocation sizes and failure traces are not inferred from host Vec behavior.
This is not a target-execution differential or mechanically verified lifting.

Six independently rebuilt Rust mutants are rejected: mode predicate, status
constant, status destination, fixstr marker, category selection and key content.
952 one-bit corruptions exercise full-body/table integrity guards; they are
integrity controls, not 952 behavioral tests. Two wrong extents and a jump-table
edge outside the function are rejected. No control is disabled for isolation.
Two additional replays from different absolute paths copy only this packet and
the two parsers, with a symlink to the authenticated artifact; both pass.

## Verification and remaining gaps

make doctor verify, make reproduce, the focused replay and both isolated replays
passed. Final verification and diff/manifest checks are recorded in validation.txt.
Raw focused output is in offline.log. Full suite and catalogue updates remain
coordinator-owned. No full identity, new byte coverage or completion gate claim.

The native body remains unmatched. Next recover the original serializer's
inlining/type context and independently compare the reserve helper and return
ABI; retain the current mismatch until a fresh compiler build actually closes it.
