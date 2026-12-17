# RE-002: Node #115 Rust sysroot identity and link-resolved std windows

- Component ID: foundation (dependency-tagged `rust-core`, `rust-alloc` and `rust-std` windows only; no first-party credit)
- Target: node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, published `rust-std` for `x86_64-unknown-linux-gnu`
- Claim status: observation (static parsing of the authenticated ELF and the published rlibs; no execution)
- Bounded question: are the registered published-sysroot windows (`RE-002-node115-std-census` and the
  legacy `DebugStruct::field` window) the exact rustc release #115 linked, and is each window the function
  its label names?

## Toolchain identity (from #115 itself)

| Evidence | #115 value | Local rustc 1.95.0 toolchain |
| --- | --- | --- |
| `.comment` rustc | `rustc version 1.95.0 (59807616e 2026-04-14)` | `rustc 1.95.0 (59807616e 2026-04-14)`, commit `59807616e1fa2540724bfbac14d7976d7e4a3860` |
| `.comment` linker | `LLD 22.1.2 (/checkout/src/llvm-project/llvm 1cb4e3833c1919c2e6fb579a23ac0e2b22587b7e)` | bundled `rust-lld --version` prints the same string |
| Embedded `/rustc/<commit>/library/...` paths | 110, all `59807616e1fa2540724bfbac14d7976d7e4a3860` (`core` 39, `alloc` 15, `std` 56) | same commit |
| `rustlib/src/rust/library` (rust-src / `-Zbuild-std`) paths | 0 | – |
| std's vendored crates (`/rust/deps/<crate>-<version>/` `Location`s) | `addr2line-0.25.1`, `gimli-0.32.3`, `hashbrown-0.16.1`, `miniz_oxide-0.8.9`, `rustc-demangle-0.1.27` | all five in the 1.95.0 rlibs; rustc 1.94.1 ships `rustc-demangle-0.1.26`, so its sysroot cannot supply #115's |

The remapped `/rustc/<commit>/library` paths and the absence of rust-src paths mean #115 linked the
prebuilt published sysroot, not a `-Zbuild-std` rebuild. `identity.json` records the channel manifest's
`rust-std` (`rust-std-1.95.0-x86_64-unknown-linux-gnu.tar.gz`, `edbd20f8…763c`) and `rustc` component
URLs and hashes, plus every input rlib digest. The `libcore`, `liballoc`, `libstd` and
`libcompiler_builtins` digests equal those `RE-002-node115-std-census` recorded.

## Method

`verify.py` resolves every relocation field of each published-sysroot window inside node memory, instead
of masking it:

- **Code** references must reach an FDE where the callee's own published 1.95.0 body is
  relocation-qualified. This check is label-free.
- **Data** references (strings, constants, vtables, `core::panic::Location` file/line/column) must equal
  node memory. Absolute pointers are followed through `.rela.dyn` RELATIVE slots, GOT slots through
  RELATIVE/GLOB_DAT, and `.plt` targets through `.rela.plt` names.
- **Candidates:** for each window, every same-length relocation-qualified function in the published core,
  alloc, std, compiler_builtins and panic_unwind rlibs is a candidate. One with no contradicted reference
  is link-consistent.

Outcomes over the 308 subject windows: 511 code edges and 637 data references equal, 232 GOT imports and
37 PLT calls name-equal. Unverifiable edges (169 callees not published-body-equal at the target, 39 `.bss`
targets) are counted and never used as evidence.

## Results

| Status | Windows |
| --- | ---: |
| Label link-consistent | 301 |
| Relabelled (unique consistent sibling, byte-identical body) | 4 |
| Ambiguous between byte-identical, link-equivalent siblings (relabelled to both) | 2 |
| No consistent sysroot candidate (removed) | 1 |

Corrections applied to `research/byte-windows.json`:

| Window | Census label | Link-resolved identity | Evidence |
| --- | --- | --- | --- |
| `node115-std-5c9d1a0` | `core::cell::lazy::panic_poisoned` | `std::sync::lazy_lock::panic_poisoned`; dependency `rust-core` → `rust-std` | message "LazyLock instance…", `Location` in `std/src/sync/lazy_lock.rs` |
| `node115-std-1681e80` | `panic_const_coroutine_resumed` | `panic_const_async_fn_resumed_panic` | message "`async fn` resumed after panicking" |
| `node115-std-5cad750` | `fs::unix::chroot` closure | `fs::unix::unlink` `Fn::call` shim | GOT import `unlink` |
| `node115-std-5ca94e0` | `SystemTime + Duration` | `Instant + Duration` | panic `Location` line/column |
| `node115-std-1681de0` | `overflow_panic::div` | `overflow_panic::neg` or `panic_const_neg_overflow` | message "attempt to negate with overflow" |
| `node115-std-168a430` | `u16` `UpperHex::fmt` | `u16` or `i16` `LowerHex::fmt` | lower-case digit table |
| `node115-std-5aabaf0` | `ParseIntError` `Display` | removed: not sysroot | switch table holds Hyperliquid strings ("max peers reached", "not validator or sentry", "abci state request rate limited") and tail-calls `Formatter::pad` |
| `node115-libcore-parent` | rustc **1.94.1** `DebugStruct::field` artifact | same body from published rustc **1.95.0** (`std-census` record 59) | bodies byte-identical (`54c4f949…`); the 1.94.1 artifact names `/rustc/e408947bf…` |

Newer packets later registered five of these windows from linked code and reached the same identities
independently: `RE-002-node115-std-panic-alias-link` (`node115-std-1681de0`, `node115-std-5c9d1a0`,
`node115-std-1681e80`), `RE-002-node115-std-formatters-link` (`node115-std-168a430`, which it narrows to
`u16`) and `RE-002-node115-std-writers-link` (`node115-std-5cad750`). Their rows supersede this
packet's relabels of those five windows. `RE-002-node115-std-float-link` likewise sources
`node115-libcore-parent` from rustc 1.95.0 linked code, so the 1.94.1 artifact is gone from the registry
and this packet's repoint to the published 1.95.0 body is no longer applied.

New windows: **8** (376 bytes; `rust-core` 1, `rust-alloc` 3, `rust-std` 4). One is a callee reached by a
link-resolved call from a verified window (`abort_on_dtor_unwind`). Eight more callees resolve here as
well, but other packets register them with the same bounds and dependencies: `handle_alloc_error` and
`__rust_alloc_error_handler` (`RE-001-node115-reserve-growth`), and six, for example
`panic_already_borrowed` and `assert_failed::<u64, u64>` (`RE-002-node115-std-assert-link`). Seven come from a sweep of all published functions:
each is relocation-qualified at an unregistered FDE, has at least one positively verified reference, is
the only link-consistent body there, and its symbol lands at exactly one FDE. The sweep rejected symbols
that land at several FDEs. The sweep runs over FDEs no other window covers, so its result follows the
registry: once other packets covered the other link-consistent placement of
`DisplayBuffer<21>::write_fmt` (`0x168a720`, `RE-002-node115-std-formatters-link`) and of
`drop_in_place::<ReentrantLockGuard<RefCell<LineWriter<StdoutRaw>>>>` (`0x163abc0`, registered as
`drop_in_place::<StdoutLock>` and filed `rust-core` by `RE-002-node115-clap-drop-and-btree-link`), the ones
left at `0x1456ce0` and `0x5c74d00` became sweep windows; this packet files the second `rust-std`, the rlib
that holds the instantiation. For example, `<fmt::Error as Debug>::fmt` lands at 50 FDEs, and byte and data
equality cannot tell these apart from a crate's own derived `Debug` for a unit `Error` type. Seven FDEs the
sweep resolves are left to the packets that register them. `0x5c74d60`
(`node115-w20-unattributed-b-5c74d60`, linked by `RE-002-node115-sysroot-shared-bindings-link`) is filed
`rust-core` there, where this packet's rlib rule gives `rust-std`; the other six carry the same
dependencies: `0x168a550` (`core::cell::BorrowError` `Display`) and
`0x5c9d1c0` (`std::thread::local::panic_access_error`) by `RE-002-node115-held-helper-link`, `0x1681e60`
(`panic_const_async_fn_resumed`) by `RE-002-node115-std-float-link`, `0x168a810` and `0x168a900`
(`DisplayBuffer<39>` and `DisplayBuffer<58>` `write_fmt`) by `RE-002-node115-std-formatters-link`, and
`0x5bb1a40` (`panic_unwind` `exception_cleanup`) by `RE-002-node115-crossbeam-epoch-link`.

## Release control (rustc 1.94.1)

The same resolution against the published rustc 1.94.1 sysroot (legacy mangling; matched by demangled path):

| Outcome over the 305 link-identified windows | Windows |
| --- | ---: |
| 1.94.1 also link-consistent | 67 |
| 1.94.1 body relocation-qualified but references contradict #115 (e.g. `Location` lines) | 16 |
| 1.94.1 body differs | 33 |
| Symbol absent in 1.94.1 | 189 |

The 1.95.0 rlibs resolve all 305; 1.94.1 resolves 67. The 1.94.1 control rows are written by the
two-argument run and are not part of `--check`.

## Reproduce

```sh
rustup toolchain install 1.95.0 1.94.1 --profile minimal
python3 research/work-items/RE-002-node115-rust-sysroot-identity/verify.py \
  "$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/lib" \
  "$(rustc +1.94.1 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/lib"
python3 research/work-items/RE-002-node115-rust-sysroot-identity/verify.py --check
(cd research/work-items/RE-002-node115-rust-sysroot-identity && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

`--check` re-resolves against the local 1.95.0 sysroot and requires byte-identical `identity.json`
(without the control section) and `bodies.bin`. `c++filt` (binutils) supplies release-independent
symbol keys.

## Limitations

- Only out-of-line functions in the published rlibs. ThinLTO-recompiled and monomorphized sysroot code
  (the other rust-core/alloc/std packets) has no published object to resolve against and is not re-checked.
- Relocation fields stay masked in the byte comparison. Resolution is evidence about identity and does not
  change raw-equal accounting.
- Bodies under 16 bytes, and calls into the middle of functions, are not resolved.
- No component gate, behavior or whole-node claim.

`bodies.bin` holds compiled Rust standard-library code (MIT OR Apache-2.0); see `rust-COPYRIGHT` and
`rust-LICENSE-MIT`.
