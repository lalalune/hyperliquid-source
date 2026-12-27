# RE-010 #3924 · What does dispatch slot 25 do with external prices?

All three `set_global` handlers match across their entire FDEs after placing the
compiler's 99 relocation operands. The handlers skip a failed name lookup
before they check the associated price. They collect the rows before testing
the caller, apply the prepared request, then attempt the two optional updates
in a fixed order.

The sole input target is Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source baseline is `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The `action-dispatch` function inventory at
`40f329ca2ad8ed0e4ccdc754648acb81fec17af8` lists the same three starts in set
M as router entries with an inlined dex-registry location. This packet covers
the handlers called from both switches in each copy. It assigns no additional
bytes to dex-registry or any callee. It requests no milestone or full-scope
gate change.

## Complete handler comparisons

Addresses are ELF virtual addresses with the end excluded. Each function is
2,801 bytes in both the target FDE and the Rust object symbol. Each has 540
decoded instructions, 55 local branches to instruction boundaries and 12
exception call-site table entries.

| Copy | Handler range | FDE | Wrapper call | Direct call | Raw bytes equal | Placed |
| --- | --- | --- | --- | --- | ---: | ---: |
| Central | `0x2830710..0x2831201` | `0x114f874` | `0x2c1b1e7` | `0x2bdc15a` | 2,672 | 2,801 |
| Timed | `0x5434da0..0x5435891` | `0x134f670` | `0x5517e07` | `0x55fa056` | 2,675 | 2,801 |
| Recording | `0x54358a0..0x5436391` | `0x134f6c4` | `0x5542977` | `0x55fb126` | 2,675 | 2,801 |

All 8,007 bytes outside relocation fields agree. In total, 8,022 of 8,403
bytes agree before placement and 8,403 agree after placement. Each object
supplies 17 PLT32, 12 GOTPCREL and 4 PC32 fields, all width four with addend
−4. The verifier independently decodes all call and RIP-relative operands,
checks their boundaries and binds one address per symbol within each build.
It resolves seven GOT slots through the target's dynamic relocations and
checks the `_Unwind_Resume` PLT import. Only the 396 compiler operand bytes
participate in placement. Branch distances, immediates, register choices and
alignment instructions remain intact.

The CIE with resolved personality, CFA program including padding, LSDA with
type entries and FDE range agree for every copy. The compiler's 16-byte zero,
43-byte unwrap message, 32-byte error vtable and 24-byte panic location
match the target data. The vtable has size 112, alignment 16, drop at
`0x44e0810` and formatter at `0x46ef6d0`. Its two method bodies are outside
this comparison. The relocated file name at `0x434c18` and location at
`0x648b990` identify `l1/src/dex_registry/clearinghouses.rs`, line 11, column
29. The independent first-DEX accessor uses that location.

## Dispatch and order of checks

The six signed jump tables use the 92-way index computed after subtracting
`0x86` from the action word and selecting index 20 on underflow. Index 25
corresponds to action word `0x9f`. The outer arms advance the payload by
eight bytes and pass it to wrappers `0x2c1aee0`, `0x55177f0` and `0x5542360`.
The direct arms likewise skip the discriminant and copy the user's 20 bytes.
The inventory records and decoded traces in [records.json](records.json)
bind both paths to each handler in the table above.

1. The handler starts an empty 32-byte price map and takes the first DEX.
   An empty DEX vector leads to the unwrap failure carrying `0x156`. The
   vector starts at state `+0x7c0` in central and timed builds and `+0x1330`
   in recording. The validator argument points to `+0x3f08` and `+0x4a78`
   respectively.
2. The external map starts at payload `+0x18`. Its count at `+0x30` must
   be below 10,001. The two paths visit ring spans and tree entries. Each
   key must be at most 100 bytes. The lookup at `0x421a8b0` returns a word
   and, on `0x1a2`, the asset index at result `+8`. A failed lookup moves
   the owned result to a cleanup call and continues. Only a recognized key
   reaches the 100-byte value check and decimal parser at `0x43099f0`.
   A signed comparison result at or below zero from `0x5c456c0` returns
   `0x7b`. Passing prices go into the existing Rust L1Map implementation.
   Excess lengths return `0x158`.
3. The count at payload `+0x10` is also limited to 10,000. The collectors
   at `0x234dd40`, `0x5b9bec0` and `0x5b9aba0` take enumerated 48-byte rows
   and produce a vector of 60-byte optional entries. See the
   [row collector packet](../RE-010-node115-clearinghouse-row-collect/README.md)
   for the separate helper comparisons. A failed collection precedes the
   predicate at `0x36c8430`. A false predicate gives `0x98`. The next calls
   prepare and apply a 104-byte request, each with index zero.
4. A successful application supplies a 24-byte owned result. The handler
   calls the same update function twice, first with flag 1 and optional
   header at `+0x50`, then flag 0 and header at `+0x38`. A failed first
   call skips the second. The success reply tag is 12. Error replies use
   tag 15 with the error beginning at `+0x10`.

## Which optional price reaches which field?

The [earlier refresh packet](../RE-010-node115-oracle-refresh/README.md)
left the flag order unresolved. In all three 934-byte helpers
(`0x2767d10`, `0x5381550`, `0x53811a0`), `edx` is saved to `ebp` and
`test bpl,bpl` at helper offset `+0x21d` selects the branch. The nonzero
path reaches the guarded store at `+0x291` to state `+0x7a8`. The zero path
reaches `+0x305` to state `+0x7a0`. Both test the byte returned through
GOT `0x64e64a8` (target `0x366f900`) and skip the store if it is nonzero.
This establishes the flag and offset pairing on the store paths. The names
`native_px` for `+0x7a8` and `usdt_usdc_px` for `+0x7a0` remain inferred
from the field order in
[the action payload definition](../../../src/node115-alt-trading-action-serialize/src/payloads.rs).
The helper traces record these branches without claiming complete helper
equivalence.

## Reproduce

Run from the repository root. The default path authenticates the release and
digest before ELF decoding, rechecks the archive and compares the generated
shard with its on-disk bytes. The Linux rebuild requires Python 3.12 with
Capstone 5.0.7, the installed Rust 1.95.0 toolchain (LLVM 22.1.2), and native
build prerequisites for the vendored allocator. The replay starts with an
empty Cargo home.

```sh
d=research/work-items/RE-010-i3924-ad23-setglobal
python3 -B "$d/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 \
  python3 -B "$d/verify.py" --rebuild
(cd "$d" && sha256sum --check MANIFEST.sha256)
```

The [low-vault harness](../RE-010-node115-dispatch-low-vault-scope/Cargo.toml)
pins `tikv-jemallocator` 0.6.0 and patches the full dependency chain to source
directories in this checkout. The verifier checks the lockfile digest before
running `cargo +1.95.0 build --locked --offline --release -j1 --target-dir
"$root/work/setglobal/target-vault" --bin scope --quiet` from that harness,
where `root` is the absolute repository root. It uses the resulting allocator
rlib under `work/setglobal/target-vault/release/deps`. From this packet,
each of `central`, `timed` and `recording` gets two fresh Rust output
directories. The verifier invokes the following command with the matching
dependency paths. It compiles a separate `--test` program with synthetic
helper implementations. The captured ELF is only read as data.

```sh
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2024 \
  --crate-type=bin --crate-name set_global --emit=obj -Copt-level=3 \
  -Coverflow-checks=yes -Ccodegen-units=5 -L "dependency=$deps" \
  --extern "tikv_jemallocator=$lib" --cfg "$copy" set_global.rs --out-dir "$out"
```

[offline.log](offline.log) preserves the original cached Linux build.
[allocator-replay.log](allocator-replay.log) records the first empty-home
failure in the end-block harness (Cargo could not resolve `tikv-jemallocator`),
the vendored `--write` run with a fresh allocator directory and the subsequent
`--rebuild` check with another empty Cargo home. The records now pin the
vendored harness. [rebuilt.hex](rebuilt.hex) and
[the isolated shard](../../byte-windows/action-dispatch-ad23-setglobal.json)
retain their original SHA-256 digests.
The records include both raw bodies, every field and target destination,
raw comparison differences, data references, unwind programs, input
hashes and rejected builds. [cases.rs](cases.rs) contributes eight fixture
tests per build in addition to three imported L1Map tests. They cover the
exact size limits, UTF-8 byte lengths, missing DEX, alias replacement,
unknown keys, both iteration paths, signed comparisons, early exits,
return tags, state offsets and update order.

## Counterexamples and limits

* Four codegen units produce matching fixed bytes and unwind data but merge
  the error drop and residual drop into one symbol. The central copy needs
  distinct addresses at fields `+0x6c` and `+0xab0`. The verifier rejects
  this result. The five-unit build preserves separate symbols.
* Widening both zero index arguments from `u32` to `usize` changes the
  loop register assignment and leaves 1,147 differing non-operand bytes.
  The choice of `u32` is sufficient for this reconstruction. The caller only
  passes zero, so the exact original index type remains open.
* Substituting the opposite state layout changes six non-operand bytes.
  The verifier also rejects 67,224 single-bit changes, 495 malformed
  relocation edits and 99 shifted-address trials across the three copies.
  Repeated operands for a single symbol move together. There are 24 distinct
  symbols in each copy. The shifted calls still pass a masked comparison.
* [set_global.rs](set_global.rs) models only the three dispatcher bodies.
  Placeholder error variants supply the observed ownership and alignment.
  The extra word on length failures can contain a previous header or an
  unspecified initial value. It is carried as opaque `MaybeUninit` storage.
  No code relies on its contents. The actual element type of the 24-byte
  result, exact DEX and validator layouts, other errors and helper APIs
  remain unresolved. Test helpers exercise the caller protocol in isolation.
  This work establishes no live execution, committed state, whole-component
  equivalence or whole-ELF result.

The next question is how the apply calls at `0x2bfa920`, `0x54df000` and
`0x54df490` construct the owned payload for reply tag 12.

## Integrated replay

[Linux rebuild](linux-3ec.log) on `3ec973d625a1aced38545d4d46000651ed099323`.
The integration revision adds two methods to `src/node115-base/src/l1_map.rs`.
The fresh build records that dependency hash. The compiler-generated symbol names changed. Their complete current
spellings are retained in the comparison. The compiled bytes, relocation
offsets, kinds, addends and comparison results are unchanged. The original
offline log records the earlier build.
