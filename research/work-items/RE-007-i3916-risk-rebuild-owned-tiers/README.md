# RE-007 #3916: correctly typed margin-table ownership

- Component: risk; Linux x86-64 node #115.
- Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source baseline: `2d65fbbc2`; new independently authored MIT Rust.
- Status: implemented ownership semantics, relocation-qualified parent,
  **unmatched complete typed clone helpers**. No gate or coverage increment.

## Gap and overlap

The integrated borrowed `Resolved` table had no owned-copy operation.
The earlier `RE-007-node115-dex-registry-register-asset` packet compares the
353-byte parent using `L1Map<usize,u64>`. That parent match does not identify
its value type: the actual callee uses 32-byte values, not eight-byte values.
The registration packet identifies the caller but does not supply this typed
ownership implementation. Catalogue seeds are empty; authenticated FDEs and
those packets supplied the leads. `git log --all --grep=3916` was reviewed;
this does not repeat the worker's pending leverage/range/mark/comparison work.
Only the new module and its three-line inclusion change existing Rust code.

`src/clearinghouse/src/margin_owned.rs` adds `Clone` for the existing tier
row/storage and `Resolved::into_owned`. It preserves the storage variant,
logical row order, prefix words, deduction, nonzero leverage, name and metadata.
It creates independent ownership, so the source may be dropped or mutated.
The existing `TierRow` representation remains unchanged. Its prefix words are
opaque here; cloning does not interpret them or validate financial formulas.

## Static evidence

All addresses are original ELF VAs (these text file offsets are VA - 0x1000).
The replay validates complete FDE extents, instruction decoding and compiler
symbol/FDE extents. `instructions.txt` keeps instruction bytes without trailing
spaces; `comparison.json` keeps source relocations and target call operands.

- The initializer calls through `0x64e94f0` at `0x3c41bd1`; the ELF RELATIVE
  entry resolves to `0x38b4cb0`. This is a focused caller check, not a census.
- Parent `0x38b4cb0..0x38b4e11` copies the string, dispatches on the
  storage niche, clones a nonempty tree through `0x3921d90` or a deque through
  `0x458a390`, and copies metadata to output +56. Its unwind edge releases
  the allocated string. Empty trees use an empty owned tree.
- Complete recursive tree helper `0x3921d90..0x392219d` allocates 552-byte
  internal nodes and 456-byte leaves. Keys start at +0x168, parent at +0x160,
  key count at +0x1c2, child edges at +0x1c8. It copies 32-byte values with
  the leverage byte at +24 and recurses into children. Two direct recursive
  calls are checked. These layouts exclude the earlier eight-byte value type.
- Complete deque helper `0x458a390..0x458a728` allocates 40 bytes per entry
  and handles both physical slices of a wrapped deque. The source uses the
  licensed Rust standard-library clone implementations, instantiated with the
  actual existing risk types; it contains no transplanted machine code.

## Comparison and limits

| Complete function | Target bytes | Compiler bytes | Result |
| --- | ---: | ---: | --- |
| owned-table parent | 353 | 353 | 315 raw-equal; 313/313 outside relocations |
| typed tree clone | 1037 | 982 | unequal extent; zero aligned credit |
| typed deque clone | 920 | 1375 | unequal extent; zero aligned credit |

The parent has ten four-byte compiler relocations. All their kinds, addends,
symbol roles and target destinations are checked, including the two clone
calls. The only normalization is those 40 compiler-recorded operand bytes.
Nothing is padded, truncated or patched. There are **zero full raw-equal
functions** and **one relocation-qualified function out of three measured**;
the parent was already registered, so this adds no unique compared coverage.
Both fresh builds produce identical bodies and relocation inventories.

The typed helpers agree on representation and copy semantics but still differ
in code generation. Their entire compiler bodies and relocations are retained,
not shortened to target lengths. The known source prefix representation is
an array of opaque words; recovering its precise semantic type and original
clone lowering remains a possible route to matching helper identity.
Allocator, panic, cleanup callees, Location data and unwind metadata are not
closed. No target execution, runtime differential proof or whole-node identity
is claimed. The new API is available in clearinghouse; the initializer itself
is not newly reconstructed or wired to this API by this change.

## Replay and validation

From repository root on Linux x86-64:

```sh
python3 research/work-items/RE-007-i3916-risk-rebuild-owned-tiers/replay.py
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=work/worker24-round7/integrated \
  cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml --lib
make doctor verify > work/worker24-round7/doctor-verify.log 2>&1
make reproduce > work/worker24-round7/reproduce.log 2>&1
```

Replay uses rustc 1.95.0 / LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7,
pyelftools and the repository's pinned, licensed jemalloc dependencies.
The packet's probe manifest is only a build harness, not a new node crate.
Cargo is offline/locked with at most two jobs; both subsequent fresh Rust
builds are sequential. All replay writes go to ignored `work/`.
Only reconstructed test executables run; the captured node is read statically.

Ten focused tests passed: native layouts, resolver/first-tier regressions,
all rotations of several deque sizes, empty and large trees, independent
lifetimes, nonzero leverage endpoints, maximum integer fields and UTF-8 names.
The integrated clearinghouse library passed 41 tests. Three decoded operand
mutations, twelve altered/truncated-body controls, and two compiled Rust
mutants (lost deduction / metadata) are rejected. The full suite and catalogue
remain coordinator-owned. `validation.txt` preserves the command results.

Next: recover the precise tier-prefix clone representation and match the two
complete helpers, then validate their allocator/cleanup/data edges. A parent
match alone cannot supply that proof.
