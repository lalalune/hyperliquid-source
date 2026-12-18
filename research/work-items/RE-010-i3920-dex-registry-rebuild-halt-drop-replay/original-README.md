# RE-010 #3920: pointer-ABI cleanup on the validator halt edge

Component: dex-registry; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `120f09890`. Static compiler comparison only; no captured execution or
emulation. No gate, registry, dependency, or production-code changes.

## Question and overlap

The earlier worker packets recover validator disable, its range collector and
selected unwind ownership. Those commits (`d6b389c6a`, `7dfaa46d0`, `e953aafa1`)
are preserved; this does not repeat them. The original unresolved halt callee
`0x2bee760` calls cleanup `0x42320d0` on its ordinary and unwind routes. Current
main registers the higher name lookup and allocator, but not this 842-byte
cleanup body. Its higher account collector `0x4473440` crosses into the
clearinghouse component, outside this worker's production code ownership.

`RE-010-node115-error-drop-copies` compares twelve other copies. Its model
**does not match this copy**: five non-relocation bytes differ. This packet
adds an independently authored Rust function-pointer anchor, reuses that MIT
layout model and its existing pinned vendored dependencies, and compares the
complete distinct cleanup body. No new top-level crate or dependency is added.
The two subsidiary destructor addresses were already registered; their fresh
comparisons here establish the direct callee ABI, not additional coverage.

## Original evidence

Coordinates are ELF virtual addresses. `comparison.json` contains original
instruction bytes (including the complete cleanup FDE), caller edges, compiler
object bytes, ELF relocation records, all four table vectors, CFI/LSDA, hashes,
and the original failed candidate. `replay.py` verifies the full target digest
and obtains FDE bounds from the ELF, not seed comments. Catalogue and seed
records were consulted; no new function boundary is inferred from a label.

- Validator caller FDE `0x2913750..0x2914169`: `0x2913f35` calls
  `0x2bee760`, the previously identified per-asset halt operation.
- Halt FDE `0x2bee760..0x2beecce`: `0x2bee8a9` and `0x2beec66` call
  `0x42320d0`, with the temporary at stack+0x50. The ordinary caller installs
  tag `0x156` immediately beforehand; its no-owned-payload route returns.
- Cleanup FDE `0x42320d0..0x423241a`: **842 bytes**. Four signed-relative
  jump tables at `0x7c7828`, `0x7c7a98`, `0x7c7b90`, `0x7c7b00` contain
  156, 26, 7 and 36 entries. Every entry must select the same relative block
  in compiler output and target. This checks complete tables, not sampled tags.
- Three I/O-error edges at `0x4232204`, `0x4232255`, `0x4232294` pass
  addresses of inline payloads (+0x18, +0x10, and boxed object's +8), to
  `0x4232440..0x4232511` (209 bytes).
- Two nested-enum edges at `0x42322c1`, `0x42323cf` resolve to
  `0x4233f10..0x4233ff2` (226 bytes).
- All allocator references bind `_rjem_sdallocx` through GOT `0x64df4a0`,
  whose actual relative relocation is `0x635de30`. Unwind calls resolve
  through the ELF's named `_Unwind_Resume` PLT. The same checks apply to both
  freshly compiled callees.

The complete parent CFG, including indirect table branches, indirect destructor
calls and cleanup landing pads, participates in the comparison. Dynamic vtable
contents themselves are not recovered by this packet.

## Rust change and comparison

`io_anchor.rs` exposes the address of `drop_in_place::<std::io::Error>` as a
Rust function pointer. This prevents LLVM argument promotion from converting
its pointer parameter to a loaded value. It adds no target bytes, assembly or
native addresses to Rust. This is a source-level way to reproduce the ABI, not
a claim that the original program exported this anchor; its compilation-unit
conditions remain unknown. The original RE-005 enum names remain placeholders;
matching destructor behavior does not establish names or non-owning payloads.

Without the anchor the model has the correct 842-byte extent but differs at
relative offsets 300, 301, 381, 382 and 449. Its three loads supply the value
ABI used by other copies, whereas this copy takes addresses. The replay
rebuilds and rejects that candidate each time. It also compiles a variant
replacing `E62(String)` with non-owning `[u64; 3]` and rejects it.

The anchored body has **788/842 raw-equal bytes**, **778/778 equal
non-relocation bytes**, and 16 actual four-byte ELF relocation fields. Placing
those fields at the explicitly checked table/callee/GOT destinations gives
842/842 equality. Source operands are retained zero-filled in `comparison.json`;
there is no transplanted target code or arbitrary instruction normalization.
Both direct Rust callees are freshly compared in full, including CFI/LSDA.
The helper results are in `helper_comparisons`; they carry no new coverage claim.

Two separate scratch source builds must produce identical function records.
Controls additionally reject changes to all 778 non-relocation instruction
bytes, each of 225 jump-table entries, and redirection of the three I/O edges
to the value-ABI sibling `0x44e1180`. Additional boundary controls reject
841-byte truncation and 843-byte padding. Full FDE lengths are required; no truncation,
padding, selected-prefix matching, or narrower full-identity claim is used.

## Reproduce

From repository root, with Rust 1.95.0, Python 3, Capstone, pyelftools, binutils
and the repository's tracked vendors:

```sh
python3 -B research/work-items/RE-010-i3920-dex-registry-rebuild-halt-error-drop/replay.py
```

The no-argument replay builds four scratch source variants offline with at most
two jobs, verifies the retained JSON, and never rewrites tracked files. Paths
are derived from the script and original manifest; scratch builds do not rely
on checkout name or depth. It imports existing comparison readers without
modifying them. Compiler settings are the existing model's release profile:
opt-level 3, overflow checks, ThinLTO, 16 codegen units, staticlib, locked
vendored dependencies; command `cargo +1.95.0 rustc --release --offline --locked
--quiet -- -Awarnings --cfg <variant>`.

`offline.log` records the successful no-argument replay. `checks.log` records
versions and `make doctor verify` / `make reproduce` outcomes. The coordinator
owns final full-suite and catalogue integration. No target/visor ran.

## Remaining gaps

This establishes one previously unregistered complete cleanup body and its
immediate destructor ABI. It does not implement or compare the whole halt
operation, account collector, validator authorization, persistence, dynamic
vtable closure, allocator internals or platform unwinder. No new behavior or
full-component identity is claimed. The next substantive question remains the
populated-account path through `0x4473440`, under clearinghouse ownership.

Resumed verification reran every original check and the two added extent
controls successfully. The fetched main tip
`b2ebe0cd1d76501f989f9c9251794657670d54b6` has no overlapping registered
window or copy of this packet. `checks.log` preserves a separate Git
branch-status failure caused by a missing shallow-history parent; direct tip
inspection and plain worktree status succeeded. No history was rewritten.
