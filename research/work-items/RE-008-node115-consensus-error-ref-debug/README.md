# RE-008 #3926 · Which function is the second ConsensusError Debug body at 0x5a2c270?

- Component ID: consensus
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main 3f9ccd1d96
- Claim status: observation (bytes, relocations, FDE, callers); inference
  (Rust item identity and String payload types, from the compiled match)
- Scope included and excluded: one complete .text FDE, 0x5a2c270..0x5a2d1f4
  (3,972 B), its jump table, literal operands, vtable images, GOT slot and
  direct callers. Excluded: helper bodies (no helper credit), the NodeError
  callers, wire discriminants, invalid tags and runtime behaviour.

ELF virtual addresses, exclusive ends. One new relocation-qualified
first-party window; no milestone change.

## Evidence

The FDE 0x5a2c270..0x5a2d1f4 has no RELATIVE slot pointing at it. The
only references in .text are four direct `call` rel32 instructions, at
0x564a940 and 0x564ad25 inside `<NodeError as Debug>::fmt` 0x564a710 and at
0x5a8aab0 and 0x5a8ae95 inside its twin 0x5a8a880 (both registered for
node-runtime by RE-005-node115-transport-runtime-logic-byte-matches). Each
call site passes `lea rdi, [rsp+0x10]`, a stack slot holding the address of
the NodeError payload (`rdi+8`), so the argument is `&&ConsensusError`. The
derived `debug_tuple_field1_finish` path was inlined into the caller and the
`dyn Debug` call was devirtualized to this function.

The body opens with `mov rax, [rdi]; movzx ecx, byte [rax]` and then
dispatches through 46 signed dwords relative to 0x938e30. Apart from that
extra load and the resulting register choice, its instruction stream is the
one of the registered plain method 0x2e30d40 (table 0x6162e4), except for
the two RPC arms (see below). [census.py](census.py) decodes the first
RIP-relative LEA after each of the 46 entries in both functions and checks
that every pair addresses the same variant name, tag by tag (tag 0
`Hardfork` ... tag 45 `CertifiedRoundsOutOfOrder`; both lists in
[offline.log](offline.log)).

In 0x2e30d40 the `RpcPeer` and `RpcRequest` arms load the string pointer
and length and call str Debug through GOT 0x64df700. Here the same arms
call 0x4f0d8d0 with `&&field` (0x5a2cae2..0x5a2caea and 0x5a2ccff..0x5a2cd09).
0x4f0d8d0 is a 20-byte body `mov rdx, rsi; mov rax, [rdi]; mov rdi,
[rax+8]; mov rsi, [rax+0x10]; jmp [0x64df700]`, i.e. `<&String as
Debug>::fmt` for String layout {cap, ptr, len}; the build binds the same
symbol to it, both as a direct call and as a vtable slot.

## Implementation and comparison

[build.sh](build.sh) checks the hashes of the repository's MIT startup error
probe (RE-012-node115-gossip-error-ownership/error.rs) and of
RE-008-node115-error-debug/accounts.rs, applies the same scratch edits as the
0x2e30d40 packet, keeps the `RpcPeer(String)` / `RpcRequest(String)` payloads,
and appends [driver.rs](driver.rs), which takes the address of
`<&ConsensusError as core::fmt::Debug>::fmt` only. Flags are those of the
0x2e30d40 packet: rustc 1.95.0, O3, overflow checks, PIE, 16 codegen units,
ThinLTO, tikv-jemallocator from the locked offline Cargo graph of
RE-008-node115-consensus-links-drop-bytes, saved temps. Nothing built is
executed.

Results ([offline.log](offline.log), two complete builds, identical
extraction):

- STT_FUNC `<&T as Debug>::fmt` h1effd6c9..., 3,972 B = target FDE extent.
- 3,417/3,972 raw-equal bytes; 3,372/3,372 equal bytes outside 150 four-byte
  RELA fields (PC32, PLT32, GOTPCREL, addend -4), pinned in
  [sites.tsv](sites.tsv). Placing destination - field VA - 4 reproduces all
  3,972 target bytes. [bodies.bin](bodies.bin) is the unmodified object
  section; [census.json](census.json) has the relocation rows.
- The 184-byte jump table at 0x938e30 is reproduced from the object's
  `.rodata` PC32 relocations.
- All 90 literal operands match target .rodata bytes; all 17 referenced
  vtable images (including the PadAdapter vtable 0x64078f8) match byte for
  byte, and their 20 RELATIVE slots bind consistently to the build's symbols.
- GOT 0x64dfad0 resolves to DebugStruct::field 0x167d950. 22 callee FDE
  starts are bound to build symbols (listed as `callee` lines).
- CIE and CFI agree; there is no LSDA.
- Truncation, extension and 3,972 single low-bit flips fail the placed
  comparison.

Controls in the same run:

- `text`: the str-delegating `Text` payload that matched 0x2e30d40 gives
  3,982 B for this instance (calls str Debug inline), so the String payload
  is required here.
- `both`: also taking the address of the plain method leaves no reference
  instance of 3,000 B or more (the plain body is not inlined into it).

## Results and limitations

New window `node115-re008-consensus-error-ref-debug-5a2c270`, 3,972 B,
relocation-qualified. No helper, copy or caller receives credit. No gate is
requested; consensus `identity` stays false.

- The `both` control shows that this single-crate probe inlines the plain
  method only when nothing else references it. In #115 the plain method
  exists separately (0x2e30d40, reached from the state.rs vtable 0x6451a60),
  so the original inlining arose from a different CGU or crate arrangement.
  That arrangement is not established.
- The two packets now disagree on the RPC payload type: String here, a
  str-delegating stand-in for 0x2e30d40. String is the simpler explanation
  for this body; why 0x2e30d40 inlines `<&String as Debug>::fmt` there is
  open. 0x4f0d8d0 is registered under abci as "ABCI state diagnostic quoted";
  the bytes above show it is the generic `<&String as Debug>::fmt` instance.
- Field types other than the RPC payloads are the layout stand-ins of the
  0x2e30d40 packet.

Next question: does a two-crate build (ConsensusError in one rlib, the
NodeError Debug caller in another, both with ThinLTO) reproduce 0x2e30d40
and 0x5a2c270 together with String payloads?

## Reproduce

Linux x86-64, Python 3.12 with pyelftools, Capstone and numpy, Rust 1.95.0,
from the repository root. Scratch output stays under work/.

```sh
p=research/work-items/RE-008-node115-consensus-error-ref-debug
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"      # static: placement, fields, tags, callers
bash "$p/build.sh" >work/error-ref-debug.log
cmp "$p/offline.log" work/error-ref-debug.log
llvm-objdump -d -Mintel --start-address=0x5a2c270 --stop-address=0x5a2d1f4 artifacts/node/115/hl-node
```
