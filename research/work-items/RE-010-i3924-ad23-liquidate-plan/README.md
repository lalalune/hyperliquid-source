# RE-010 #3924 · How Liquidate builds the per-asset plan

**Linux x86-64 node #115** has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet covers the complete private action-dispatch function
`0x3ddbe40..0x3ddc57e`, with an exclusive end. The
[function inventory](../RE-010-node115-action-dispatch-function-inventory/inventory.tsv)
identifies three callers through the GOT. This extends the
[Liquidate admission packet](../RE-010-i3924-ad23-liquidate/README.md),
where the initial Rust trial was 1,976 bytes.

**All 1,722 bytes outside compiler relocation operands match.** The #115
FDE, Rust function symbol and compiler FDE each cover 1,854 bytes. The
unplaced object has 1,736 raw equal bytes. Its CIE, CFA program including
padding, personality and complete LSDA including all 22 call-site spans
agree. The only FDE of this length in #115 starts at `0x3ddbe40`.

## Reproduce on Linux x86-64

Run at repository root with the artifact in `artifacts/node/115/hl-node`.
The verifier needs the sibling Liquidate packet, repository tools,
Python 3.12, Capstone, pyelftools and rustup with Rust 1.95.0 installed.
Exact versions and fresh checks are in [offline.log](offline.log).

```sh
p=research/work-items/RE-010-i3924-ad23-liquidate-plan
python3 -B "$p/verify.py" >work/liquidate-plan-check.log
cmp work/liquidate-plan-check.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) compares freshly computed results with the evidence
and the [one-window shard](../../byte-windows/action-dispatch-ad23-liquidate-plan.json).
Use `--write` to intentionally regenerate those outputs. The verifier
first checks the pinned artifact size, SHA-256, ELF machine and GOT
bindings with the sibling packet's verifier. Only independently authored
Rust tests execute. The captured ELF stays data throughout.

[build.py](build.py) compiles [resolver.rs](resolver.rs) into an rlib.
The small [archive consumer](handler.rs) retains the function and selects
the allocator ABI from the MIT
[child-vault build](../RE-010-i3924-ad23-childvault/allocator.rs),
originally from the [zero-set packet](../RE-010-node115-zero-set-direct/main.rs).
Its external allocator symbols remain unresolved in the static archive.
The verifier extracts the whole Rust symbol from the saved ThinLTO object
before linking. Native fixture tests use the system allocator.

The complete argument lists, including temporary and rustc path remapping,
are under `compiler.command` in [records.json](records.json). The code
generation flags are equivalent to the following in a fresh directory.

```sh
rustup run 1.95.0 rustc --edition=2021 --target=x86_64-unknown-linux-gnu \
  -Copt-level=3 -Coverflow-checks=yes --crate-type=rlib -Ccodegen-units=256 resolver.rs
rustup run 1.95.0 rustc --edition=2021 --target=x86_64-unknown-linux-gnu \
  -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes \
  -Cllvm-args=-inline-threshold=180 -Cllvm-args=-import-instr-limit=85 \
  --crate-type=staticlib -Csave-temps -Clto=thin --emit=link \
  --extern resolver=libresolver.rlib handler.rs
```

Two separate builds must agree on the entire selected object hash, raw
function bytes, relocations and frame. The compile step receives source
files and no bytes from the node.

## Observations

All three callers pass a result pointer in RDI, a 20-byte default address
via RSI and the owned normalized groups via RDX. Their indirect calls
at central `0x262aa00+0x377`, timed `0x523e710+0x166` and recording
`0x523d6b0+0x166` resolve through the RELATIVE slot at `0x64e5fb8`.

1. The search uses either the ordered tree or a sorted deque. An explicit
   row for the default returns tag `0x26` before processing any assets.
2. Success starts with the default in a new vector. Iteration appends
   every explicit address in key order, including addresses with empty
   sets. Each normalized asset is inserted with that address. Reassignment
   returns `0x25` and the asset at error offset 8. Both paths release the
   remaining input and partially built output.
3. The successful 80-byte plan contains a vector at 0, the asset-to-address
   map at 24 and the copied default at 56. The fresh map is a deque through
   64 distinct assets and a tree at 65. Its Rust representation, type
   names and unobserved error variants are inferred. Only the two observed
   error variants have asserted behavior here.

## Comparisons and controls

[proof.py](proof.py) disassembles all 388 instruction starts and checks
the operand positions against 21 PLT32 and 12 GOTPCREL compiler
relocations. Each occupies four bytes and has addend -4. The sole indirect
register call uses the loaded `memcmp` GLOB_DAT slot. The verifier also
checks the allocator and other RELATIVE slots, direct callee FDE extents
and the `_Unwind_Resume` PLT jump and JUMP_SLOT. The address census is
explicit. Applying its 33 values to the Rust object reproduces the target
bytes. The shard uses [the unplaced object](rebuilt.hex) and all 33 fields.
The placement calculation provides an operand check only. No linked-image
claim is made.

[records.json](records.json) retains both raw bodies, full frame records,
the unmodified compiler comparisons and two alternate source builds.
Reversing the consuming iterator match arms changes 12 fixed bytes at
`+0x1c3..+0x1ce` with an equal frame. Constructing the result directly
instead of calling `Prepared::new` gives 1,848 bytes and 20 LSDA spans.
All 14,832 single-bit changes to the placed body, truncation, a swapped
`dying_next` destination and separate CIE, CFA and LSDA mutations fail
the corresponding checks.

[differential.py](differential.py) reruns the 156 sibling vectors reaching
this helper and six additional 65-row cases through each handler in the
[static interpreter](../../../tools/x86_115.py). Those cases include tree
search past the final key, two default hits, early and late duplicate
assets, and simultaneous promotion of both maps. Each run checks the
observed normalized groups, the downstream plan or initialized error
payload, preserved caller state and sized releases with no live temporary
allocations. The only hooks cover allocation, copying, comparison and
the subsequent synthetic trade result.

The 486 static runs reached 322 of 388 instruction starts. Remaining
starts include padding, a redundant branch and exceptional cleanup.
The [162 input rows](vectors.tsv) span 40 cases. In [replay.rs](replay.rs)
each observed normalized input is replayed in Rust as a tree, contiguous
deque and wrapped deque, for 486 successful comparisons. This tests Rust
representation independence. The handlers themselves construct the
normalized representation according to size. Three one-byte interpreter
changes and four wrong Rust variants give the prescribed failures.

## Limits

The helper names are inferred from layout, call sites, behavior and
compiler symbols. Four direct dependency comparisons agree in fixed bytes
and unwind at `0x392e0b0`, `0x3ddc9f0`, `0x3ddcac0` and `0x45537a0`.
Other dependencies differ, including the insertion helper at `0x3cdc920`
and the output destructor at `0x3ddd7f0`. All available compiler-side
helper records and mismatches are retained. No dependency credit is
requested. The three calling handler bodies, general trading effects,
exceptional execution and original declarations remain open.
