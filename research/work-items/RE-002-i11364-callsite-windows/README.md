# RE-002 #11364 · The 13 call-site windows: which call decides the row, and which build gives it

- Component ID: unwind records across components (delivery area 4 of #3929, issue #11364); windows of `risk`,
  `bridge`, `node-runtime`, `serialization`, `dex-registry` and sysroot packets
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; the builds are the repository harnesses named below
- Toolchain: rustc/cargo 1.95.0 (59807616e 2026-04-14), LLVM 22.1.2, `--target x86_64-unknown-linux-gnu`,
  `RUSTFLAGS='-C save-temps --cap-lints allow -C linker=/usr/bin/true'` as in
  [compare.py](../RE-002-node115-unwind-comparison/compare.py); `@16` = opt-level 3, thin LTO, overflow checks,
  16 codegen units through `CARGO_PROFILE_RELEASE_*`
- Claim status: observation (node call-site rows, call instructions, callee FDEs and tables; compiled tables);
  inference (why LLVM wrote each row); unresolved (the build condition of 6 windows)
- Scope included: the 13 windows with result `call-site-ranges` in
  [results.tsv](../RE-002-node115-unwind-comparison/results.tsv). Excluded: the code of these windows (registered by
  their owning packets), all other windows, whole-section comparison.
- No code window is registered and no gate changes. results.tsv is not edited; it is the ledger of compare.py.

## Result

The 13 windows fall into three classes. `verify.py` re-derives every column below from the node, and compares the
node's table with the compiled one call by call: for each `call` instruction it looks up the row of the return
address minus one, as the personality routine does, and lists the calls whose row (landing pad, action) differs.
`sdallocx` (GOT `0x64df4a0`) is declared `nounwind` by Rust and never unwinds, so its rows cannot change behaviour.

| Window | Size | Class | Deciding call | Callee in the node | Calls whose row differs | Status |
| --- | ---: | :-: | --- | --- | --- | --- |
| `0x3bfa110` | 350 | 1 | `+0x2e call 0x3ceb880` | 1572 B, 3 rows without pad, `_Unwind_Resume` at `0x3cebe99` | `+0x2e`, sdallocx `+0x9c` | **settled here** |
| `0x3f0e920` | 488 | 1 | `+0x32 call 0x368b9d0` | 3035 B, `_Unwind_Resume` at `0x368c5a0` | `+0x32`, sdallocx `+0xdf` | **settled here** |
| `0x3f0eb10` | 618 | 1 | `+0x32 call 0x368c5b0` | 3529 B, `_Unwind_Resume` at `0x368d36e` | `+0x32`, sdallocx `+0x12d` | **settled here** |
| `0x564a410` | 614 | 1 | `+0x68 call 0x15ae7f0` | 522 B, `_Unwind_Resume` at `0x15ae9f5` | `+0x68` | **settled here** |
| `0x232be90`, `0x232c5f0`, `0x232d270` | 687 each | 1 | `+0x22 call 0x2cd7ac0` | element decoder | (compiled table in RE-005) | settled by [RE-005 container records](../RE-005-node115-bincode-fork-container-unwind-records/README.md) |
| `0x3f1b650` | 123 | 2 | `+0x3b jmp 0x3f3b450` (tail call) | 189 B, no table, calls only sdallocx | sdallocx `+0x2c` | open |
| `0x3f219a0` | 123 | 2 | `+0x3b jmp 0x3f404c0` (tail call) | 135 B, no table, calls only sdallocx | sdallocx `+0x2c` | open |
| `0x3f25bd0` | 123 | 2 | `+0x3b jmp 0x3f429c0` (tail call) | 225 B, no table, calls only sdallocx | sdallocx `+0x2c` | open |
| `0x5a4c620` | 188 | 2 | `+0x5f jmp [0x64e4cb8]` -> `0x5a8e7c0` | 57 B `Arc::drop_slow`, no table, calls only sdallocx | none | open |
| `0x5a4e770` | 132 | 2 | `+0x20 jmp [0x64e4cb8]` -> `0x5a8e7c0` | same | sdallocx `+0x3b` | open |
| `0x1542210` | 275 | 3 | none | | none | open |

**Class 1: the node lists a call, the rebuild drops it** (7 windows). LLVM writes a row for a stretch of code only if
a call in it may unwind, judged by the callee's `nounwind` attribute in the caller's module. In the harnesses the
callee is a call-boundary placeholder whose body is only `black_box`, so LLVM infers `nounwind` and leaves the call
out; the personality would then call `terminate` where the node unwinds. The node's callee can unwind: it calls
`_Unwind_Resume` or has rows without pad. One `if black_box(false) { panic!() }` in the placeholder gives the node's
table, and the caller's code stays equal outside relocation fields. A placeholder that cannot panic therefore produces a
wrong exception table in its caller; the reconstruction has to keep this property of the callee.

**Class 2: the node omits a tail call, the rebuild lists it** (5 windows). The tail-called function has no table and
calls nothing but sdallocx, so LLVM can infer `nounwind` once it sees the body. The node's module saw it, the
rebuild's did not. The twin `0x2c9b1b0` (the same 132 code bytes as `0x5a4e770`, the same tail call through GOT
`0x64e4cb8`) has the rebuild's table in the node itself, so this is a matter of which module holds the caller, not of
source. A tail call leaves no return address in the caller, so its row is never looked up; the only calls whose rows
differ are sdallocx calls. The tables are byte-different but give every call that can unwind the same treatment.

**Class 3: same calls, a try range that starts earlier** (`0x1542210`). Node rows `(0,209,-)`, `(209,5,pad 248)`;
compiled (`probe_sort` of [sysroot-btree-sort-wave1](../RE-002-node115-sysroot-btree-sort-wave1/README.md), CGU 1)
`(0,187,-)`, `(187,27,pad 248)`, the rest equal. The range of the invoke at `+0xd1` (`call 0x1538720`) begins at
`+0xbb` in the rebuild, right after the sdallocx call at `+0xb8`, and at `+0xd1` in the node. `+0xbb..+0xd1` holds
only `lea`/`add` argument setup, so no call changes its row. Inference: in the rebuild the argument address is
selected after the invoke's begin label; which source or module difference causes that is not known.

### Builds (`verify.py --rebuild`)

Each class-1 window settled here is built twice from the same harness, with and without the one may-unwind branch
in the placeholder; the source file is restored afterwards and checked by digest.

| Build | Windows | Placeholder can panic | Placeholder only `black_box` |
| --- | --- | --- | --- |
| [src/node115-risk-spot-keyed-refresh](../../../src/node115-risk-spot-keyed-refresh/main.rs) `rebuild_keyed`, own profile | `0x3bfa110` | equal | call-site-ranges |
| [bridge_w4_harness](../RE-011-i3917-bridge-fde-wave4/bridge_w4_harness/main_stub/src/bin/w4_a.rs) `vote_inner_bool`, `vote_inner_val`, `@16` | `0x3f0e920`, `0x3f0eb10` | equal, equal | call-site-ranges |
| [wave4 harness](../RE-012-i3927-node-runtime-first-party-logic-wave4/harness/src/main.rs) `sk_from_slice`, `@16` | `0x564a410` | equal | call-site-ranges |

"Equal" is the full result of [tools/unwind_compare_115.py](../../../tools/unwind_compare_115.py): range, call frame
program, CIE, personality, exception table and type entries, with the code equal outside relocation fields. The
`compiled_lsda` of these four windows in records.json is the table of the `black_box` build; for classes 2 and 3 it is
the table of the build named in `compiled_in`.

The branch is committed only in `src/node115-risk-spot-keyed-refresh/main.rs`, the maintained reconstruction. Its
packet [RE-007-node115-risk-spot-keyed-refresh](../RE-007-node115-risk-spot-keyed-refresh/README.md) still reports
`rebuild identical` and its test passes; its MANIFEST pins the new source. The harnesses of the other packets are left
as they are; `verify.py --rebuild` applies and reverts the edit.

### Negative results for the open windows

- `0x3f1b650`, `0x3f219a0`, `0x3f25bd0` with the dex-registry batch-12 harness and `alt_state_decode` at 64 (its own
  profile), 16 and 32 codegen units: every build has one instance of
  `drop_in_place<Result<Hip3Schema, serde_json::Error>>`, and the result stays `call-site-ranges`. In the 64-unit
  build its tail call goes to a `drop_in_place<Hip3Schema>` promoted from another module (`.llvm.` suffix). The node
  has three callers with three distinct callees (`0x3f3b450`, `0x3f404c0`, `0x3f429c0`).
- `0x5a4e770` with the wave6 harness: `-C llvm-args=-disable-thinlto-funcattrs=false` changes nothing, and moving
  `Box376OrArc` into its own crate changes the code (result `range`), so neither is the node's build.

## Reproduce

```sh
python3 research/work-items/RE-002-i11364-callsite-windows/verify.py            # node only, no compiler
python3 research/work-items/RE-002-i11364-callsite-windows/verify.py --rebuild  # + 6 builds, offline
```

[offline.log](offline.log) is the output of `--rebuild` on an x86-64 Ubuntu 24.04 host, built offline
(`--offline --locked`), checkout path replaced by `<repo>`.

The first command re-derives from the node the 13 tables, the deciding instruction (offset, mnemonic, direct target
or GOT slot resolved through `.rela.dyn`), the callee's size, rows without pad, `_Unwind_Resume` calls and call
targets (also through a register loaded from a GOT slot), and the calls whose row differs from the recorded compiled
table, and compares them with [records.json](records.json). It checks the classes: a class-1 callee must be able to
unwind and the deciding call must be the only non-sdallocx call that differs; a class-2 callee must have no table and
only sdallocx calls, and no non-sdallocx call may differ; class 3 must differ in no non-sdallocx call. Six negative
controls must be rejected: a deciding offset moved by one byte, the disputed row removed, the callee's `_Unwind_Resume`
denied, the class flipped, the node's own table claimed as the compiled one, and one bit of the node's table for
`0x3bfa110` flipped.

## Next

Class 2 needs a build in which the drop glue and the function it tail-calls share a module. For `0x5a4e770` and
`0x5a4c620`, find which function of the node's crate pulls `Arc<_>::drop_slow` `0x5a8e7c0` into the same codegen
unit; for the three `Hip3Schema` drops, the node shows three distinct `drop_in_place<Hip3Schema>` copies. Class 3
(`0x1542210`) needs the BTreeMap instance whose value drop `0x1538720` is invoked with its argument computed before the
invoke.
