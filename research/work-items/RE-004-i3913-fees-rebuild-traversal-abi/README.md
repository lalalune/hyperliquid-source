# RE-004 #3913: fee second-pass traversal driver ABI

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: fees. Source/reference checkout: `8d9eabef1cbb8ede6e13a6819cba0beabf3cc68e.
Claim: a compiler-produced, relocation-bound match of the complete 126-byte
scheduler-entry adapter at ELF VA `0x3ddba40..0x3ddbabe`. External helper
implementations, scheduling completion and whole-solvency behavior remain open.

## New result and overlap

The earlier solvency-reference packet leaves the second pass as a stand-in.
The point-classifier and failure-selection crates already cover the numerical
kernel and winner selection; this packet does not repeat them. The catalogue
and all byte-window shards contained no comparison at `0x3ddba40` or
`0x457cbf0`. The seed catalogue explicitly contains no inferred-address seeds.
The earlier point-classifier packet supplies traversal observations, but no
compiler proof of this adapter. Latest fetched main `a3b36188d` has no changes
to the three relevant existing fee crates. No registry or gate is edited.

`bridge.rs` independently reconstructs the driver with declared external
helpers, not stand-in helper bodies. Two rustc 1.95.0 object builds agree.
All 114 non-relocation bytes match. Binding the three actual compiler
relocations produces **126/126 raw-equal bytes**, without changing an opcode,
inserting target instructions, or masking additional bytes. These destination
bindings come from the observed target xrefs; they are not independent proof
of the helpers or a linked executable. `compiler.bin` retains original output;
`bound.bin` retains the relocation-applied comparison body. Relocation reversal
restores the compiler body exactly.

The accompanying outer-bridge candidate remains an honest **180 vs 188 byte
extent mismatch**, with different copy/store scheduling. It is not truncated,
padded, normalized, counted as matching, or used to claim caller identity.

## Observations and recovered contract

`observations.txt` contains the complete 42-instruction driver body.
`comparison.json` preserves actual FDE/CIE bytes, compiler/target hashes,
helper FDE records, xrefs, all relocation operands and controls. Every address
is an ELF virtual address. The two verified direct calls tie this function to
fees: `0x36a5cb2 -> 0x457cbf0`, then `0x457cc9b -> 0x3ddba40`.

* Save the first input word before calling `0x5bbd780` with EDI=0. Dereference
  the returned cell once. Non-null selects the pointer cell at worker+`0x110`;
  null calls through slot `0x64e4e70` to obtain a cell instead. The actual
  `R_X86_64_RELATIVE` addend and helper FDE are recorded, not guessed from a name.
* Dereference the selected cell and read a machine word at registry+`0x208`.
  Names worker/registry/available are interpretations, whereas the offsets,
  pointer indirections and branch polarity are direct observations.
* Advance the consumer address by **8 bytes**. Compute the unsigned maximum
  of the available word and the boolean `count == usize::MAX`. This is not
  unconditionally `max(available, 1)`: count=6, available=0 passes zero;
  sentinel count=MAX, available=0 passes one. The all-ones sentinel therefore
  changes split initialization, not the original count forwarded downstream.
* Call `0x3ebec70` with eight machine-level arguments: output pointer, original
  count, zero, computed split count, one, scale pointer, scale length, advanced
  consumer pointer. The last two are stack arguments. Return the original
  output pointer. No driver path writes the result directly.

The outer bridge establishes count=6, six scale values, bound=MAX, range
0..MAX, direction byte=0, and the original captured-input pointer. Its two
array copies and scratch storage motivate the explicit candidate layout.
They do not establish the source type names or complete ownership contract.
The output is deliberately opaque (`*mut u8`), with no invented result size.
Raw pointers and a `MaybeUninit` scratch byte avoid asserting initialization
that the observed bridge does not perform. Candidate functions are unsafe:
valid memory, lifetime, aliasing and ordinary external returns are premises.

## Reproduce

From the authorized Linux repository checkout, with rustc 1.95.0, pyelftools
and Capstone installed:

```sh
python3 research/work-items/RE-004-i3913-fees-rebuild-traversal-abi/check.py
(cd research/work-items/RE-004-i3913-fees-rebuild-traversal-abi && sha256sum -c MANIFEST.sha256)
make doctor verify > work/worker28-doctor-verify.log 2>&1
make reproduce > work/worker28-traversal-reproduce.log 2>&1
```

The checker runs rustc twice, sequentially, with edition 2024, library object
output, opt-level 3, panic=abort and relocation-model=static. No dependencies,
Cargo graph, network or captured/candidate executable execution is involved.
Static relocation mode is a comparison choice, not recovered whole-node build
provenance. Artifacts regenerate under `work/worker28/traversal-abi/`.

Controls reject all 126 one-byte corruptions, each of three destination+8
perturbations, and both shortened and extended bodies. The checker validates
instruction coverage, local branch destinations and relocation field/call
boundaries, plus FDE extents and both fee-chain xrefs. It retains 25 boundary
examples for the split expression; these illustrate the byte-proven branch
semantics, not runtime differential tests. It also asserts the outer mismatch
so it cannot silently become a claimed match. Archived comparison records
must equal the regenerated records on replay.

## Remaining gaps

This resolves a concrete call/ABI boundary in the previously opaque second
pass, not its entire scheduler. TLS initialization, the registry getter,
`0x3ebec70` traversal, downstream splitting/cancellation, diagnostic allocation,
floating-point environment and the outer solvency stand-in still need closure.
No whole-function behavioral identity, full fee schedule acceptance, native
execution result, full-suite result, or gate change is claimed. Next: recover
`0x3ebec70` splitting and its serial/cancellation transitions against this
now compiler-checked eight-argument boundary.
