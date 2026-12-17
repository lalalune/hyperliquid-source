# RE-010 #3917: native normalized bridge head writer

Component: bridge; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`.
New Rust is independently authored, MIT. Claim: complete head-dispatch recovery
with compiler-checked native descriptor offsets, conditional on the raw-leaf
and vector-allocation call boundaries. No full-function identity claim.

## Selection and scope

Reviewed the bridge component paths, empty seed catalogue, existing normalization,
size, raw-token writer, dynamic-tail and collector packets, and the ethabi binding
packet. The previous worker predicate-pair increment is deliberately untouched.
The existing vendor comparison and operand map cover this helper's dependency
identity; this increment adds an independent native-layout Rust recovery and
boundary corpus for the **normalized head writer**, not new first-party coverage.
No shared registry, generated file, old packet, crate root or acceptance gate
changes. No signing, request hashing, network access, captured execution or
emulation. Only the newly authored Rust fixtures execute.

## Original observations

All addresses are ELF VAs. The complete FDE is `0x169e5a0..0x169e649`, 169 bytes;
file offset is `0x169d5a0`. `observations.asm` covers every instruction in this
extent, excluding alignment after the return paths. `records.json` authenticates
this FDE and the focused caller/raw-writer/growth FDEs, with their CFG edges and
RIP-relative relocation bindings. The caller at `0x169e22a` reaches this helper
from the complete `0x169e1d0..0x169e342` body; this is not a global xref census.

Input registers: RDI points to a normalized descriptor, RSI to a word vector,
EDX holds a u32 offset. The descriptor tag is a u32 at +0. Class 0 loads the raw
pointer at +8 and tail-jumps to `0x169df80`. Class 1 reads child pointer/count
at +16/+24 and advances by 32 bytes; its recursive call at `0x169e638` explicitly
zeros EDX. Classes 2, 3 and 4 do not inspect child descriptors or count fields:
they append 28 zero bytes followed by the supplied offset in big-endian order.
The unsigned `(tag - 2) < 3` branch groups those three dynamic classes.

The word vector uses capacity/pointer/length at +0/+8/+16. A full vector calls
through slot `0x64e2160`, whose ELF RELATIVE relocation points to `0x169c890`.
The append then advances length by one. No other call/data dependency occurs
in this head body besides the raw writer and self recursion. Names such as
StaticGroup and DynamicGroup are inferred from established normalized-class
semantics, not recovered source identifiers. Invalid tags and forged descriptors
are outside the valid Rust enum domain.

## Independent implementation and comparison

`implementation.rs` has all five classes with their observed native payload
layout. The fixture checks size 32, initialized tag/count/pointer fields and
child-vector fields; it never reads padding. Raw token descriptors are 40 bytes.
The raw-leaf implementation is an explicit external Rust call boundary. The
fixture substitutes a spy which asserts the leaf pointer's sentinel and emits
an identifiable word. This validates forwarding and visit order, not raw-token
encoding again. Allocation uses Rust Vec and normal successful allocation.

`comparison.json` retains unmodified compiler bytes, complete symbol length,
object digest, options and every source RELA field. Two sequential fresh builds
must agree byte-for-byte. Both source and target are 169 bytes, but they are
**not raw equal**. No masks or relocation placement are applied. The source
uses GOT-relative raw-writer and recursive references, whereas the target has
a direct tail jump and a direct recursive call. The compiler also places its
cold Vec growth block differently and allocates different loop registers.
The source growth symbol and target growth slot have the same role but are not
claimed identical. No source bytes are patched, padded, trimmed or transplanted.
The equal lengths do not establish native panic, allocator, helper or ELF identity.

## Replay and controls

From repository root, no required arguments:

```sh
python3 research/work-items/RE-010-i3917-bridge-rebuild-native-head-writer/replay.py
```

Requires pinned rustc 1.95.0, Python, Capstone and pyelftools. Exact rustc version
and flags are retained in `comparison.json`; build settings are edition 2021,
opt-level 3, checked arithmetic and panic=abort. Fixtures use opt-level 2.
Builds are sequential and all temporary output goes below `work/w32/native-head`.
The replay imports only the existing static ELF reader from the recursive-size
packet; its source is pinned in this packet's manifest. That reader authenticates
the entire target, decodes actual EH FDEs and resolves ELF dynamic relocations.
`--record` is an authorship option; normal replay never rewrites tracked files.

1,896 deterministic cases cover all classes, empty and nested static groups,
nested dynamic groups which must not be traversed, distinct raw leaf values,
u32 offsets 0/1/31/32/255/256/2^31/u32::MAX, preexisting destination words and
zero/nonzero spare capacities. Python constructs expected word streams from
the decoded class contracts independently of the Rust writer. Four separately
compiled mutants change byte order, propagate the outer offset into static
children, drop raw leaves, or place offsets four bytes early; each must fail.
170 integrity controls reject every one-byte body change and one truncation by
hash commitment. These are static integrity controls, not mutant target execution.

## Results and limitations

`results.json` and `validation.txt` contain the actual focused outcomes.
`make doctor`, `make verify` and `make reproduce` were run with verbose logs under
`work/w32/`. Doctor reports unavailable Ghidra and rustc 1.94.1; the native tools
and rustc 1.95.0 used here are available. Full suite/catalogue remain coordinator
owned. Initial replay rejected an assumed caller in `0x169e350`; focused original
disassembly identified the direct caller at `0x169e22a`, and the replay was fixed
to authenticate that actual caller rather than weakening its assertion.

Unresolved: raw-leaf callee integration, allocator/growth identity, panic and
unwind behavior, compiler placement and direct-call shape, full request encoder
integration, and whole-ELF identity. This packet remains a compiled candidate
rather than a public crate export. No gate or new coverage credit is requested.
Next bounded question: link the recovered raw writer and head writer with native
call visibility and the established growth specialization, then compare complete
compiler output including all relocation targets.
