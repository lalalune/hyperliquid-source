# RE-010 #3924 · How slot 13 reaches the three child vault handlers

Component `action-dispatch`. The independent Rust model in [probe.rs](probe.rs)
reproduces all three complete `net_child_vault_positions` handler bodies
in Linux x86-64 node #115. The target is `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source reference is `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

| Copy | FDE virtual address range | File offset | Instructions | Raw equal | Equal outside fields | Placed equal |
|---|---|---|---:|---:|---:|---:|
| Central | `0x273f660..0x273fd18` | `0x273e660` | 366 | 1,645/1,720 | 1,644/1,644 | 1,720/1,720 |
| Timed | `0x534a630..0x534ac66` | `0x5349630` | 331 | 1,507/1,590 | 1,506/1,506 | 1,590/1,590 |
| Recording | `0x5349ff0..0x534a626` | `0x5348ff0` | 331 | 1,507/1,590 | 1,506/1,506 | 1,590/1,590 |
| **Total** | | | **1,028** | **4,659/4,900** | **4,656/4,656** | **4,900/4,900** |

## Evidence for the entry points

The [entry inventory](../RE-010-node115-action-entry-inventory/entries.tsv)
names slot 13. The inventory at `40f329ca2ad8ed0e4ccdc754648acb81fec17af8`
lists these same three starts as M, rule `owner-inventory`, note
`router-entry`. Its dex-registry lead is consistent with the inlined panic
location described below. The two paths to each entry provide the basis
for action-dispatch attribution. All addresses are unrebased ELF VAs, with
exclusive range ends.

| Copy | Outer table | Outer call → wrapper | Wrapper call → handler | Inner table | Inner direct call |
|---|---|---|---|---|---|
| Central | `0x609f00` | `0x2bdae22 → 0x2c07730` | `0x2c07a6d → 0x273f660` | `0x60a360` | `0x2bdc4ba` |
| Timed | `0x92688c` | `0x54a4062 → 0x5529670` | `0x5529cc4 → 0x534a630` | `0x927b08` | `0x55fa3b6` |
| Recording | `0x92671c` | `0x54a35f2 → 0x55501b0` | `0x5550804 → 0x5349ff0` | `0x927c78` | `0x55fb486` |

[verify.py](verify.py) authenticates the target before decoding. It checks
the signed relative switch sequence for each table and verifies that all
92 entries land on instruction starts in the enclosing FDE. It follows
slot 13 through each wrapper and direct inner arm. Both paths skip eight
bytes of action header and pass a copied 20-byte value via RDX. The raw
paths, body bytes, FDE coordinates, compiler fields and differences are in
[records.json](records.json). The source excerpt in [rebuilt.hex](rebuilt.hex)
concatenates the three unplaced object bodies in table order.

## Observations and model

Offsets in this section are relative to each handler start or the named
object. Names and Rust types are inferences.

1. The two set headers in the request start at +0 and +0x18. The handler
   first tests the count at +0x28 against 10,001, then walks 32-bit keys
   from the second tree. Only after successful resolution does it test
   the count at +0x10. Both checks accept 10,000. Failure stores 0x158
   and the address of the corresponding header. The role of the stored
   address beyond this write is unknown.
2. Each key goes through GOT slot `0x64e5b38` to `0x46aac00`. The earlier
   [wire-asset reconstruction](../RE-004-i3908-b19-wire-asset-and-scaled-product/README.md)
   independently identifies the perp and spot cases. The handler checks
   the returned 0x1a2 word, then the market tag at +8. A spot result
   takes the 0x174 exit before loading the index at +0x10. Its shared
   store writes R13, which may still hold the prior index. The Rust model
   keeps that word as `MaybeUninit<usize>` and never reads a value out of it.
3. The perp index is divided by 10,000. The registry begins at exchange
   +0x7c0 in central and timed, +0x1330 in recording. The second context
   address for the resolver is exchange +0x90 in all three. An invalid
   quotient reaches `Result::unwrap` with 0x156. Success drops the
   unneeded error and tests the word at row +0x378 with a 0x510 stride.
   The present case, modeled as an optional name, yields 0x65 and the
   current index. Accepted indices enter an ordered set.
4. The first tree is cloned. The last call receives the exchange, user,
   cloned children and collected indices. Its destination is `0x2bde720`,
   `0x54a7160` or `0x54a7c70`, respectively. A result word of 0x1a2
   becomes outer tag 14. An error from either boundary is propagated
   under outer tag 15, with 112 bytes of error storage at +0x10.

## Comparison and controls

Each comparison spans one full target FDE and one complete compiler
`STT_FUNC`. Only the compiler's four-byte PC32, PLT32 and GOTPCREL
operands are excluded in the normalized comparison, 19 central and 21 in
each other copy. The verifier checks each field against an independent
offset, kind, symbol role and destination, then writes its signed
PC-relative value into a temporary copy for the full placed comparison.
Every local branch, padding byte and instruction opcode participates.
The CIE, CFA program, resolved personality, LSDA and type entries agree
using [the frame reader](../../../tools/unwind_compare_115.py). There
are 10 LSDA sites in central and 11 each in timed and recording.

The verifier also compares the compiler's panic text, source locations,
source path bytes and error vtable layout. The error vtable at
`0x648c5f8` has size 112 and alignment 16 with drop and formatting slots
resolving to `0x44e0810` and `0x46ef6d0`. The independent
[lookup helper](l1/src/dex_registry/clearinghouses.rs) places the unwrap
at the observed `l1/src/dex_registry/clearinghouses.rs:11:29`. These data
checks include nested RELATIVE slot addends. The unwind PLT jump resolves
through the `_Unwind_Resume` JUMP_SLOT. Per-callee target hashes and
the lengths of the compiler's direct callees are retained separately.

The central control uses an ordinary iterator. Its 1,720-byte body still
differs at +0x3d8, +0x3d9 and +0x3de. At +0x3d7 it emits `jb +0x29a`
then `jmp +0x270` where #115 has `jae +0x270` then `jmp +0x29a`.
The fused iterator with an explicit nonempty guard reproduces the native
order. Earlier trials using plain greater-than checks emitted
`cmp 10000` and `jbe` in place of `cmp 10001` and `jb`, leaving four
bytes different per trial body in central and timed. The selected flag
and saturated count comparisons preserve both bounds.

The verifier rejects 39,200 single-bit target changes, 305 relocation
edits, six origin or extent changes and all three cross-copy substitutions
of the final callee. The wrong destinations pass a masked comparison and
fail placement. The [fixture suite](cases.rs) runs 11 cases per build
configuration, including empty sets, 10,000 and 10,001 counts, check
precedence, both market cases, duplicate indices, invalid quotient,
propagation of both boundary errors and child clone independence.

## Reproduce

Run from the repository root. [offline.log](offline.log) records the
Linux x86-64 checks with Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
commit `59807616e1fa2540724bfbac14d7976d7e4a3860` and LLVM 22.1.2.

```sh
p=research/work-items/RE-010-i3924-ad23-childvault
python3 -B "$p"/verify.py --rebuild
python3 -B "$p"/verify.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[build.py](build.py) creates two fresh temporary directories under
`work/childvault`. Both builds agree on the three principal bodies,
relocations, data, unwind records, helper sizes and plain iterator control.
There are no Cargo dependencies or lockfile. The underlying commands
from each temporary directory are equivalent to the following. The
central negative build additionally uses `--cfg plain_iter`.

```sh
sysroot=$(rustc +1.95.0 --print sysroot)
rev=59807616e1fa2540724bfbac14d7976d7e4a3860
set -- --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes \
  "--remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$rev"
rustc +1.95.0 "$@" --crate-type=rlib resolver.rs
for copy in central timed recording
do
  mkdir "$copy"
  rustc +1.95.0 "$@" --crate-type=bin --crate-name=probe --emit=obj \
    -Ccodegen-units=16 -Clto=thin -Cllvm-args=-phi-node-folding-threshold=0 \
    --cfg "$copy" --extern resolver=libresolver.rlib --out-dir "$copy" probe.rs
done
```

The global allocator shim in [allocator.rs](allocator.rs) is reused
under MIT from [the zero-set packet](../RE-010-node115-zero-set-direct/main.rs).
It influences inlining in the unlinked central object. The tests compile
the resolver with `--cfg fixture` and use the default system allocator.
Only the synthetic fixture executable runs. The captured node is always
read as data. For intentional regeneration, `verify.py --write` runs the
full checks and replaces this packet's records, excerpt and
[component shard](../../byte-windows/action-dispatch-ad23-childvault.json).

## Limits and next question

The source and build profile establish a reproducible model. Original
source spelling and build flags remain unknown. The outer wrappers are
call-site evidence only. [resolver.rs](resolver.rs) and the final netting
function are opaque boundaries in the comparison. Unobserved error cases
supply representation and drop glue. Their behavior, formatting and
destructor bodies remain outside this result. See the separate
[error drop comparison](../RE-010-node115-error-drop-copies/README.md)
for `0x44e0810`. The set helpers have separate sysroot evidence. Their local object sizes can differ from the
target, including the timed insert at 305 versus 351 bytes. No helper
credit, whole-ELF identity or component gate is requested. The next
question is how the three final callees consume the cloned child and
perp sets and which errors they can return.
