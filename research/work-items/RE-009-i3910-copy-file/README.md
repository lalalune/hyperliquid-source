# RE-009 #3910 • base::fu copy_file (0x1505de0) and its two callees

- Component ID: `storage` lead in the [owner-checked inventory](../RE-009-i3910-storage-inventory-owners/README.md)
  (`0x1505de0..0x1505f8f`, 431 B, rule `inventory`). The body sits in the base crate segment
  0x14c2a40..0x15ed290, so the [owner audit](../RE-009-i3910-storage-owner-audit/README.md) rule
  would place any window here under `foundation`.
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main 9ec5f3d02e
- Claim status: observation (target bytes, slots, constants, the rebuilt comparisons); inference
  (the names `copy_file`, `ensure_dirs`, `sleep_retry`, taken from the format strings).
- Scope: the FDE 0x1505de0 and the FDEs it reaches that are rebuilt from the same source,
  0x15020f0 (ensure_dirs, inlined into copy_file) and 0x15612a0 (sleep_retry for the copy closure).
  Excluded: the caller 0x44681e0, std/anyhow callees, and the other ten inlined ensure_dirs sites.
  No new byte window is registered: copy_file does not match yet.

ELF virtual addresses. Static analysis and offline Rust builds only; no captured executable was run.

## Question

The [checkpoint retries packet](../RE-009-node115-checkpoint-retries/README.md) reports that its
copy_file caller "differs in extent" and that the parent helper 0x15020f0 "differs in the UTF-8
result test". What is 0x1505de0, and does it rebuild inside the
[base::fu probe](../RE-009-node115-file-utils/README.md), where the GOT-called helpers live?

## Observations (target bytes, re-derived by `verify.py`)

- 0x1505de0 saves `src` (rdi/rsi) and `dst` (rdx/rcx) and calls slot 0x64e0950 → 0x1500d20
  (`is_file`, registered `node115-fp-storage-checkpoint-1500d20`). False goes to the tail at
  0x1505f1a: the template 0x43fe7b (`copy_file: source file {} doesn't exist`) with `&&str`
  Display 0x15ebba0, wrapped as one argument of the `{}` template 0x43b857 through the
  LimitedDisplay formatter 0x14ce760, then `format_inner` (slot 0x64df6e8 → 0x141e3a0) and
  `anyhow::Error::msg` 0x14cbdd0. This is the `err!` macro shape the base::fu probe already uses.
- True: the inlined parent computation (Components, prefix tag 6, state 0x201; `next_back`
  slot 0x64e0938 → 0x5cab560, `as_path` 0x64e09b0 → 0x5c8e8c0, `from_utf8` 0x64dfca8 → 0x16815e0)
  falls back to `dst` on None or invalid UTF-8; then `is_dir` (0x64e0928 → 0x1500a60) and, if
  absent, `DirBuilder{mode 0o777, recursive}` `_create` (0x64e0940 → 0x5c8f4c0). An error goes to
  the ensure_dirs closure 0x1500b90 (`ensure_dirs {dir}: {e}`) and is returned.
- Otherwise 0x1505ee6 calls 0x15612a0 directly with the closure `(&src, &dst)` in rdi/rsi,
  `"copy_file"` (0x465a30, 9 B) and the slice 0x465a18 of three f64 `(1.0, 5.0, 30.0)`
  (r9d = 3). The low bit of the returned tag selects the error in rdx; Ok becomes `()`.
- 0x15612a0 runs `std::sys::fs::copy` (0x64e11f8 → 0x5c9bd10), converts the io::Error with
  0x14cc980, sleeps through `duration_from_seconds` (0x64e0f70 → 0x15ed960) and
  `clock_nanosleep`, and reports `sleep_retry retried {name} for sleep times {times:?} last err {e}`.
- The only caller found is 0x446860a in the restore-mode dispatch 0x44681e0, through GOT
  0x64e0a58. The standalone ensure_dirs 0x15020f0 is exported through GOT 0x64e0028.

## Implementation and comparison

`build.sh` copies the base::fu probe workspace of
[RE-009-node115-file-utils](../RE-009-node115-file-utils/README.md) (Rust 1.95.0, ThinLTO, 256
codegen units, overflow checks), appends [overlay/fu_copy.rs](overlay/fu_copy.rs) to
`base/src/fu.rs`, adds [overlay/sleep_retry.rs](overlay/sleep_retry.rs) as `base::sleep_retry`
(retry body as in the checkpoint retries probe, `duration_from_seconds` as in
src/node115-base/src/cadence.rs) and calls `copy_file` from the app. Seven registry crates that
the box's offline cargo cache lacks are patched to the repository's vendored copies at the
locked versions (byteorder 1.5.1, shlex 1.3.0, tikv-jemallocator 0.6.0, tikv-jemalloc-sys
0.6.1, cc 1.14.0, find-msvc-tools 0.1.18, autocfg 1.5.2); nothing was downloaded.

`verify.py` binds every relocation field against #115 (direct destinations, GOT RELATIVE
addends, constants compared with the rebuilt object's bytes) and checks the target facts above.

| #115 FDE | Function | Bytes | Raw equal | Outside relocations | Relocations bound |
| --- | --- | ---: | ---: | --- | ---: |
| 0x15020f0 | ensure_dirs | 210 | 186 | equal | 6/6 |
| 0x15612a0 | sleep_retry::<copy_file closure> | 654 | 580 | equal | 17/19 |
| 0x1505de0 | copy_file | 431 | 342 | 27 bytes differ | 16/16 |

- ensure_dirs and sleep_retry now rebuild exactly (outside relocations) from one source with
  their caller. Both were already registered from earlier placements
  (`node115-fp-storage-checkpoint-parent-15020f0`, `node115-fp-storage-retries-15612a0`); this adds
  no coverage. The two unbound sleep_retry fields point at the `assert_eq!` operands of the
  inlined `thread::sleep` (0x459e70 in .rodata and the Location 0x64c3bc8), which carry
  relocations of their own.
- copy_file has the target extent (431 B, not the earlier mismatch) and the same instruction
  sequence; every one of the 27 differing bytes is the 8-bit `%rsp` displacement of one of 27
  instructions (listed by `verify.py`). The frame is the same size (0xc8). The target puts the
  parent `Components`, the fallback `dir` and the outer format argument in one slot at +0x08,
  `DirBuilder` with the `next_back` result at +0x78, and the inner `fmt::Arguments` alone at +0x68.
  The rebuild shares `dir` with the inner Arguments (+0x08) and `DirBuilder` with `Components`
  (+0x18). The rebuild's machine IR before LLVM stack coloring ([stack-coloring.txt](stack-coloring.txt),
  `-print-before=stack-coloring`) suggests why it cannot share `dir` (`%stack.4`) with `Components`
  (`%stack.2`): `LIFETIME_START %stack.4` comes before the inlined `parent()` call. The target's frame implies a `dir` lifetime that starts after it.

## Controls (`controls.py`, log in offline.log)

Each control rebuilds the workspace with one edit and reports copy_file (size, bytes differing
outside relocations) and ensure_dirs (size, unmasked equal):

- Unchanged result (431 B, the same 27 bytes): `#[inline(never)]` copy_file; positional `{}`;
  error built in a `let`; `Err(..)?`; `if let Err(e) = ensure_dirs(..)`; result bound with `let`;
  closure bound with `let`; static delay array; `&src`/`&dst`; `map_err(anyhow::Error::from)`
  closure; `#[inline]`/`#[inline(always)]` ensure_dirs (then no standalone
  ensure_dirs is emitted); `#[inline]` parent_dir; is_file without
  `#[inline(never)]`; `match`/`if let` fallback in ensure_dirs; early-return ensure_dirs; codegen
  units 16; edition 2024; debug = 1.
- Different code: `and_then(Path::to_str)` in ensure_dirs (ensure_dirs no longer matches, copy_file
  30 B differ), a body that writes ensure_dirs out inline (443 B), a helper for the missing-source
  error (459 B), `Path` arguments to `fs::copy` (453 B), `#[inline(never)]` parent_dir (copy_file 315 B, ensure_dirs 126 B),
  a separate `mkdirs(dir)` helper (ensure_dirs 243 B, copy_file 231 B, not inlined), copy_file in
  its own module (231 B, ensure_dirs not inlined).

So the body and its callees are settled, while the source construct that shortens the `dir`
lifetime is still unknown.

## Reproduce

    p=research/work-items/RE-009-i3910-copy-file
    python3 $p/verify.py                                 # no build; prints RESULT PASS
    d=$(bash $p/build.sh work/cf) && python3 $p/verify.py --object "$d"
    python3 $p/controls.py work/cf-controls              # about 30 rebuilds

## Results and limitations

- New: semantics and bindings of 0x1505de0 (431 B), with the same extent and instruction sequence;
  27 stack-displacement bytes remain. Exact source reproduction of 0x15020f0 (210 B) and
  0x15612a0 (654 B) inside the base::fu probe, which settles the earlier ensure_dirs mismatch.
- Not claimed: no byte window and no gate change. The ten other inlined ensure_dirs sites
  (0x1502638 ... 0x15057bb) are unregistered and may show the same frame difference.
- Next question: which ensure_dirs or copy_file construct makes `dir` live only after the
  parent computation? A probe of one of the other inlined sites would show whether the slot
  sharing is specific to copy_file.
