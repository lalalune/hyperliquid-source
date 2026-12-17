# RE-009 (#3910): rebuilds of storage residual FDEs, partial

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Toolchain: rustc 1.95.0 (59807616e 2026-04-14).

This census matches rebuilt functions only against the 31 FDEs listed in the
[storage residual census](../RE-009-i3910-storage-residual-fdes/README.md)
(storage-disjoint, unregistered at commit `813e94283`). Restricting the targets
keeps the census from tagging identical generic instantiations owned by other
components as `storage`. It registers **7 windows, 781 B** (655 B raw-equal,
relocation-qualified). Six were registered earlier: the anyhow 1.0.86 window
(100 B), 4 small sysroot-generic thunks (53 B, `rust-core`) and the tokio
window (258 B). **New in this revision: one alloc window, 370 B** (0x5165970,
`BTreeMap::from_iter`, dependency `rust-alloc`). None of them is storage
glue; they are library code instantiated in storage call paths.

## Observation (from `offline.log`)

| Target extent | Bytes | Raw-equal | Rebuilt symbol |
| --- | ---: | ---: | --- |
| 0x1695cd0-0x1695cdc | 12 | 8 | `<&anyhow::Error as Debug>::fmt` (small tier) |
| 0x1696120-0x1696184 | 100 | 84 | `anyhow::kind::Adhoc::new::<String>` |
| 0x1698d10-0x1698d27 | 23 | 19 | `<&String as Display>::fmt` (small tier) |
| 0x46dcf90-0x46dcf99 | 9 | 5 | `<&std::io::Error as Debug>::fmt` (small tier) |
| 0x56161a0-0x56161a9 | 9 | 6 | `<&std::io::Error as Debug>::fmt` (small tier) |
| 0x2ab9190-0x2ab9292 | 258 | 207 | `drop_in_place<poll_future::Guard<BlockingTask<F>, BlockingSchedule>>` (tokio, TLS-relaxed) |
| 0x5165970-0x5165ae2 | 370 | 326 | `<BTreeMap<K, V> as FromIterator<(K, V)>>::from_iter` (alloc) |

The four small windows were already listed in the storage residual census and
are newly registered here (none of the extents was in `research/byte-windows.json`).

Relocation bindings in the target, with GOT slots resolved through `.rela.dyn`:

| Offset | Rebuilt relocation symbol | Target destination | Registered label at destination |
| ---: | --- | --- | --- |
| 17 | `std::backtrace::Backtrace::capture` | GOT 0x64e00b8 to 0x5c8afb0 | `std::backtrace::Backtrace::capture` |
| 57 | section-local `construct` | 0x1696070 | anyhow `construct` FDE twin of 0x14cc590 |
| 88 | `_rjem_sdallocx` | GOT 0x64df4a0 to 0x635de30 | `_rjem_sdallocx` |
| 96 | `_Unwind_Resume` | 0x63f0a50 (PLT) | none |

The function is referenced twice from 0x1698c00, the checkpoint removal-retry
helper in the residual list.

Small-tier bindings (each thunk has one GOT tail call):

| Window | Relocation symbol | Target destination | Registered label at destination |
| --- | --- | --- | --- |
| 0x1695cd0 | anyhow `ErrorImpl::debug` | GOT 0x64dfc18 to 0x14566a0 | anyhow (1.0.86) `ErrorImpl::debug` |
| 0x1698d10 | `core::fmt::Formatter::pad` | GOT 0x64df720 to 0x167fa70 | rustc 1.95.0 `Formatter::pad` |
| 0x46dcf90, 0x56161a0 | std `io::error::repr_bitpacked::Repr` Debug fmt | GOT 0x64e1878 to 0x5ca7ea0 | std (rustc-1.95.0-sysroot) same symbol |

Negative control in the same run: the harness also emits anyhow's
`<anyhow::Error as Debug>::fmt`, whose 9 B body has the same bytes as the
`&io::Error` thunks once the relocation is masked. The label gate rejects it at
0x46dcf90 and 0x56161a0 because its callee (`ErrorImpl::debug`) is not the
registered function at 0x5ca7ea0 (`rejected_small_unbound_candidates` in
`census.json`, last section of `offline.log`).

## Tokio blocking-task panic guard (0x2ab9190)

Observation (offline.log, bindings section): the 258 B FDE is
`Core::drop_future_or_output` with `set_stage(Stage::Consumed)` inlined, reached
from the landing pad of the blocking-task poll at 0x2b2be60 (the unwinding drop of
the `poll_future` guard). It writes tag 2 into a 1000 B stage at Core+0x18 (task id
at Core+0x10), calls the stage drop 0x2ab3c40 twice (normal and cleanup path) and
copies the new stage with `memcpy(.., 0x3e8)`. Its GOT and direct bindings land on
registered windows with the same symbol: tokio `TaskIdGuard` drop (0x5cf6e20),
std TLS destructor `register` (0x5ca0d20), the tokio context TLS destructor
(0x5cdf410) and `panic_in_cleanup`. The only non-relocation difference is the
`mov r15, [rip+GOTTPOFF]` to `mov r15, imm` TLS IE-to-LE linker relaxation, which
`tools/byte_progress.py` verifies (`1 TLS-relaxed` in the log).

Method: `harness/src/main.rs` spawns a blocking closure that captures a `String`,
an `Arc` and 960 B of plain data (992 B closure, so the stage gets its own tag and
is 1000 B) and can panic, so the guard has a landing pad. The harness needs
`codegen-units = 1`; with the default 16 units `set_stage` stays an outlined 247 B
function (the target has that form for other types, for example 0x16e2a10) and no
separate guard drop exists (`controls.py`, variant `main-crate-cgu16` in
`offline.log`: two outlined `set_stage` copies, 247 B and 237 B, and no
`poll_future` Guard drop symbol; the baseline has the 258 B Guard drop). The other five windows
are unchanged under `codegen-units = 1`.

Inference and limits: the probe closure type stands in for the target closure.
The match fixes the layout facts above, not the closure body or its output type
(the target output is a 992 B enum with a 4 byte tag, values 0 to 2, read from
0x2ab3c40). The window is labelled tokio 1.53.1 because that is the rebuilt
crate; this body does not distinguish nearby tokio versions. `classify_symbol`
admits a symbol that names the probe crate only for this one generic prefix
(`GENERIC_OVER_PROBE_TYPE`).

## BTreeMap from_iter (0x5165970)

Observation (target disassembly, `offline.log` bindings): the caller
0x4e33ef0 passes a 40 B iterator by pointer: two captured pointers, an
`array::IntoIter` range 0..2 and the data word 0x100 (keys 0 and 1). The Vec
collect 0x5b77f30 (16 B elements) calls the fold 0x543e5b0, which for each key
calls 0x57c6530 (the core L1 open in the residual list) with the key in edx and
a `&str` read through the second capture, allocates 0x68 B (an `Arc` with an
88 B value) and stores the key byte at element+0 and the `Arc` at element+8.
`bulk_push` 0x4ce0120 stores the key byte at leaf+0x64, the value pointer at
leaf+8, compares keys by byte and on a duplicate key runs `lock dec` on the
dropped `Arc`. So the map is `BTreeMap<K, Arc<V>>` with K a 1 byte enum (tags 3
and 4 are the `Peekable` None niches), built from
`[K::A, K::B].into_iter().map(|k| (k, Arc::new(open(ctx, k, s)))).collect()`.

Method: `harness/btmap` is a second crate with the default 16 codegen units.
`btmap::ballast` instantiates the same std generics for 16 other types, and
the value drop (`Db::drop` calls a function that can panic) can unwind.
An earlier revision of this README said both were required (no unwinding
drop: 345 B; one module: 376 B; modules without ballast: 847 B). Those numbers
came from unlogged scratch builds, and the logged controls do not reproduce
them: `controls.py` (last section of `offline.log`) rebuilds the harness with
the value drop made non-panicking, with no `Drop` impl, with one module and no
ballast, with modules and no ballast, and with 16 codegen units in the main
crate. In every variant the `from_iter` called by `build_map` in the linked
binary is 370 B with the same masked instruction stream
(`84-insn/9d9db5646954`) as the baseline. So the ballast and the unwinding
value drop are not shown to matter for this body; they stay in the harness
because the census was generated with them.
The 370 B copy in
`offline.log` is equal to the target except relocation fields; every
binding lands on the target function of the same role (Vec collect, bulk_push,
insertion sort, driftsort, jemalloc, `handle_alloc_error`, the outlined
`Vec<(K, Arc<V>)>` drop 0x51b2290, `panic_in_cleanup`).

Inference and limits: the probe types stand in for the target key enum and
value type. The match fixes their layout (1 byte key, 8 byte `Arc`, value drop
may unwind), not their names. The registry label on 0x51b2290 names a
different probe type with the same layout; the binding gate checks the address
and role, not the type name. The callers 0x4e33ef0 (949 B) and 0x57c6530
(2948 B) remain unreproduced.

## Small tier gate

Below 48 B, masked bytes alone do not identify a function (many thunks share a
shape). A small FDE (8 to 47 B) is accepted only when: the template comes from
the harness crate objects (not build-script crates); every relocation is a code
binding; and each binding, resolved through its `.rela.dyn` GOT slot, lands in
a registered node115 window whose label names the same symbol (legacy
`17h...E` hash removed, since crate metadata hashes differ between builds).
Templates with equal masked bytes but different relocation symbols are kept as
separate candidates. `--verify` recomputes the label for every small binding.

## Inference

The caller builds an error with `anyhow!(s)` where `s` is an owned `String`:
the macro dispatches through `kind::Adhoc::new`, which captures the backtrace
and calls `Error::construct`. A direct `anyhow::Error::msg(String)` gives a
different 110 B body, which matches other, already registered, copies
(0x14cbdd0 and others). That comparison came from a scratch build and is not
logged here.

## Method and reproduce

`harness/` is a standalone bin (anyhow =1.0.86, tikv-jemallocator =0.6.0 as the
global allocator, tokio =1.53.1 (features `full`), `lto = "thin"`,
`codegen-units = 1`, `overflow-checks = true`, no unsafe code), plus the path
crate `harness/btmap` (`codegen-units = 16`, no dependencies, no unsafe code).
`census.py` is the RE-009 rocksdb crate census (gates: exact FDE extent,
at least 48 B, relocation-qualified comparison, no first-party Location,
relocation-binding gate) with targets restricted to the residual list and
attribution by crate rule.

```sh
bash research/work-items/RE-009-i3910-storage-residual-rebuilds/check.sh
python3 tools/register_census_delta.py research/work-items/RE-009-i3910-storage-residual-rebuilds
python3 -B research/work-items/RE-009-i3910-storage-residual-rebuilds/controls.py   # control builds (optional, about 2 min)
```

## Overlap gate

`census.py` refuses any window that another packet already holds. Work-item
records that only restate one of this census's own registered extents are
not counted as held: `RE-009-i3910-storage-relocations-wave4/comparison.json`
lists 0x1696120 and 0x5165970 under this census's window ids, and
`RE-009-node115-core-hub-collection/records.json` (on main since the #11149
merge, after this census registered 0x5165970) compares the same 0x5165970
extent (370 B, 326 raw-equal) with no registry row of its own. Windows
registered by other packets still count as held. Registry credit for
0x5165970 stays with this census, once.

## Unknowns

- 15 of the 31 residual FDEs are still uncovered. The last step of `offline.log`
  (residual census `--check`, run before this commit registers 0x5165970) reports
  15 covered: the 6 earlier windows of this census and 9 from other packets.
- `DebugSet::entries` for `btree_set::Iter<String>` (0x25f8440, 0x41c6d50,
  0x50ede10, 585 B each) is not reproduced. Observation: the target calls an
  outlined `btree_map::Iter<String, SetValZST>::next` (0x2389250, 534 B; it
  returns the key in rax and the zero-sized value address node+0x114 in rdx)
  and an outlined `<&String as Debug>::fmt` (0x2d48220, 20 B). Scratch builds
  (not logged) inline the iterator and give `entries` 848 to 896 B.
  Add crate rules and harness code here as they are reproduced.
