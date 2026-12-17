# RE-005: `<[u64; 4] as Decode>::decode` limit-branch residual (node #115)

- Component ID: `serialization` (`z_forks/bincode-fork`), identity gate (open).
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: crates.io `bincode` 2.0.1 (MIT), read for line/structure comparison only; not vendored.
- Claim status: observation + inference; **partial, no gate requested**.
- Scope: the two serialization-owned FDEs excluded from byte claims in
  `RE-005-node115-bincode-fork-cross-cgu-identity`: `0x2cd7d90..0x2cd7fac` (540 B, CGU 1)
  and `0x5821540..0x582171f` (479 B, CGU 2). Static analysis only; the target is never executed.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-u64x4-decode-limit-branch/repro.py --self-test
# rebuild (rustc 1.95.0 (59807616e 2026-04-14), opt-level=3, overflow-checks, lto=thin, codegen-units=1):
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-u64x4-decode-limit-branch/repro.py --self-test --rebuild
# scripted negative variants (about 5 min):
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-u64x4-decode-limit-branch/repro.py --self-test --negatives
# post-link input block order (needs llvm-tools for 1.95.0):
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-u64x4-decode-limit-branch/repro.py --self-test --prelink-order
# JumpThreading trace on a non-LTO replay (needs llvm-tools for 1.95.0):
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-u64x4-decode-limit-branch/repro.py --self-test --jt-trace
```

`--rebuild` compiles the fork primitives already used by the cross-CGU packet
(`BINCODE_FORK_LIB_RS`) plus `array_decode.rs` (upstream-shaped `collect_into_array`,
runtime-limit `unclaim_bytes_read`, `[T; N]::decode`) into a ThinLTO binary driven by
`signature_caller.rs` (`Signature { r: [u64; 4], s: [u64; 4], v: u8 }`, the shape of the
#115 callers `0x2cd7830`/`0x5821020`). The out-of-line `[T; N]::decode` is compared with
`0x5821540`; relocation fields (32-bit fields named by `.rela.text`) are masked.

## Evidence (observations)

1. Both target FDEs begin the limit check with `83 3e 01 75` (`cmp dword [rsi],1; jne`) at
   offset +20; every later per-element unclaim uses `49 83 3e 00 74` (`cmp qword [r14],0; je`).
2. The #115 panic Locations in these bodies are `z_forks/bincode-fork/src/de/impls.rs:499:20`
   and `src/de/decoder.rs:93:13`. In bincode 2.0.1 those exact coordinates are
   `result.unwrap()` in `impl Decode for [T; N]` and `self.bytes_read -= n` inside
   `unclaim_bytes_read`. The fork therefore keeps the 2.0.1 line layout for both files.
3. Upstream tests `C::LIMIT.is_some()` (a const); #115 reads a runtime tag at decoder `+0x0`
   and the limit at `+0x8`, with `bytes_read` at `+0x20`.

## Comparison results (raw, against 0x5821540, 479 B)

| unclaim condition | length | raw-equal | non-relocation diffs |
| --- | ---: | ---: | --- |
| `self.config.limit().is_some()` | 479 | 448/479 | `[20, 22, 23]`: rebuild `80 3e 00 74` (`cmp byte [rsi],0; je`) |
| `if let Some(_) = self.config.limit()` | 479 | 442/479 | `[125,128,129,192,195,196,255,258,259]`: the three later unclaims become `41 83 3e 01 75` |

Normalization mask: only relocation fields (32 bytes). No variant is byte-identical, so
**no bytes are claimed** and these FDEs stay outside the identity totals.

## Inference

The LLVM IR before `x86-isel` is the same in the matched `<u64 as Decode>::decode`
(`0x2cd7ac0`) and in the rebuilt `[T; N]::decode`: `trunc nuw i64 %tag to i1` feeding the
entry branch. In the rebuild, JumpThreading places the no-limit thread block before the limit
block, so instruction selection inverts the branch and emits the byte form. #115 kept the
non-inverted `cmp dword,1; jne` form while still using the `== 0` form for later unclaims.
This means the 3-byte residual is a block-order effect of the source/pass shape. It is not a
semantic difference: both builds implement the same claim/unclaim charging.

## Negative results

**Scripted and logged (run 3):** `repro.py --negatives` rebuilds 19 variants and fails if any is
byte-identical to `0x5821540`. Their measured length, raw-equal count, bytes at +20 and non-relocation diffs
are in `offline.log` (the raw output of `repro.py --self-test --rebuild --block-order --prelink-order --jt-trace --negatives`). In
summary: the unclaim forms `limit.is_some()` (field), `!matches!(.., None)`, `is_none() {} else`, the claim
`match` with `None` first, `#[inline]` on `limit()` / claim / unclaim, no LTO, `panic=abort`, `debuginfo=1`
and a `RUSTC_BOOTSTRAP=1` control all give 479 B with diffs `[20, 22, 23]`; `!= None` gives the `if let`
residual; `limit()` `#[inline(never)]` gives 528 B; `codegen-units=16`/`256` and `opt-level=2` give 482 B;
`-C lto=fat` gives 470 B.

**Correction (run 3):** run 2 below listed `-Zinline-mir=no`, `-Zmir-opt-level=1` and
`-Zmir-enable-passes=-JumpThreading` with the residual unchanged at `[20, 22, 23]`. The scripted rebuilds
(`offline.log`) show that each one keeps the inverted first check (`80 3e 00 74` at +20) but changes the body
to 490/490/489 B with about 410 non-relocation diffs. The run-2 sentence that removing MIR inlining and MIR jump
threading changes nothing is therefore wrong as stated; only the first-check form is unchanged.

**Unlogged (run 1/2, prose only, no committed script or output):** the `unty` u8 fast path, `Decoder`-trait
routing (494 B), the own `enum Limit` (476 B, 41/479), the cargo workspace (483 B), the verbatim upstream
`impl_core.rs`, `let ... else` and expression-form claims, early-return unclaim, the three-caller build, the
config-enum `limit()` conversion (476 B), and the non-generic claim (455 B / 572 B). Treat their numbers as
unverified notes.

### Run 1 notes (unlogged unless repeated above)

- Upstream `unty::type_equal::<T, u8>()` fast path added to `[T; N]::decode`: no change.
- Claim/unclaim routed through a `Decoder` trait with `#[inline]`: no change (with the upstream
  `ok_or` claim body, length becomes 494 B).
- `#[inline]`/plain/`#[inline(always)]` on `claim_bytes_read`, `unclaim_bytes_read`, `limit()`:
  no change; `#[inline(never)]` on `limit()` gives 528 B.
- `!= None` behaves as `if let`; `!matches!(.., None)` and the field-level `limit.is_some()`
  behave as `is_some()`.
- A `match`-form claim: no change.
- Own `enum Limit { NoLimit, Bytes(usize) }`: the first check becomes `cmp dword,1; jne`, but the
  limit compare becomes a memory operand and the unclaims flip (476 B, 41/479 raw-equal).
- `codegen-units=16` and `256`: 482 B, with more diffs.

## Block-order proof (run 2)

`--block-order` needs the `llvm-tools` component of 1.95.0: LLVM 22.1.2 `opt`/`llc`, the same
LLVM named in the #115 `.comment`. It rebuilds the `is_some` variant and takes the post-ThinLTO bitcode
(`*.thin-lto-after-pm.bc`). It names the values with `opt -passes=instnamer` and then runs `llc -O3
-relocation-model=pic` twice:

| IR given to `llc` | non-relocation diffs vs `0x5821540` | outside direct-call rel32 fields |
| --- | --- | --- |
| as optimized | `[20,22,23, 95,96, 162,163, 229,230, 292,293]` | `[20, 22, 23]` |
| entry false-successor block (`bb6`, a one-instruction `br`) moved after the true successor (`bb11`) | `[95,96, 162,163, 229,230, 292,293]` | none |

The remaining diffs sit in the four `e8 rel32` calls. In #115 they target the CGU 2 copy of
`<u64 as Decode>::decode` (`0x5821250`). In the `llc` object they target the local copy in the same
section, so no relocation is emitted. **Observation:** with that one block moved, the 479 B body is
identical to #115 up to these direct-call displacements.

**Mechanism (run 2 inference from LLVM 22.1.2 `JumpThreading.cpp` `threadEdge`; the rebuild side is now logged by `--jt-trace`, see run 4):** the new `.thread` block is
created and then `NewBB->moveAfter(PredBB)`. In the rebuild, `PredBB` is the entry block. Before the first
`JumpThreading` run, the claim no-limit edge already goes straight from the entry to the merge block
(SimplifyCFG has folded the empty `Ok(())` arm), so the thread block lands directly after the entry.
SelectionDAG then sees the false successor as the layout successor and does not invert the branch,
which gives `cmp byte [rsi],0; je`. **Inference:** in #115 the predecessor of the threaded edge came after the limit
path. This means the no-limit arm still had its own block when JumpThreading ran. The source or pipeline
shape that keeps that block is still **unknown**.

Additional negative results this run (unlogged prose from run 2; see the scripted/corrected list above):
cargo workspace (`fork` rlib + caller lib + bin, release `lto = "thin"`, default codegen-units; 483 B
because of GOT calls, same first-check diff); `-C lto=fat` (470 B); `panic=abort`; `debuginfo=1`;
no LTO; `opt-level=2` (482 B); verbatim upstream `de/impl_core.rs` (`uninit_array`,
`array_assume_init`, `slice_assume_init_mut`); claim as a `match` with the `None` arm first; `let ... else`;
expression-form claim; unclaim as an early return / `is_none() {} else`; three callers with different
struct shapes (#115 has 8 call sites); and as diagnostics only (`RUSTC_BOOTSTRAP=1`)
`-Zinline-mir=no`, `-Zinline-mir-hint-threshold=10`, `-Zmir-opt-level=1`, `-Zmir-enable-passes=-JumpThreading`.
Further negatives: a config enum converted to Option<usize> in limit() makes the first check right but loses the
hoisted limit load and flips later unclaims (476 B, as in run 1); claim as a non-generic fork-crate function gives 455 B
(not inlined) or 572 B when it is only ThinLTO-imported (rlib -Zcross-crate-inline-threshold=never, diagnostic).
(Run 2 concluded from the -Z diagnostics that MIR does not matter; see the run 3 correction above.)

Reproduce: `PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-u64x4-decode-limit-branch/repro.py --self-test --block-order`.

**JumpThreading trace (run 4, `--jt-trace`, offline.log).** The rebuild is replayed without LTO from
unoptimized caller IR (`rustc -C no-prepopulate-passes --emit=llvm-ir`, `opt -passes=instnamer`, then
`opt -O3` + `llc -O3 -relocation-model=pic`). It gives the same 479 B body with `[20, 22, 23]` outside the call
rel32 fields. `opt -O3 -print-changed` filtered to the function shows that the first `JumpThreadingPass` is the
first pass after which a `.thread` block (`bb5.i.lr.ph.i.thread`, the no-limit loop preheader) sits directly after
`start`. Before that pass the order is `start, bb1.i, bb10.i` (limit path first). **Observation (rebuild only):**
the entry no-limit edge is threaded on its own. Only the entry knows the tag is 0, so the inlined unclaim check
resolves differently from the limit-ok edge. The new block lands after its predecessor, the entry. **Inference
(#115):** the #115 shape threads this edge from a predecessor that comes after the Err block, or never threads it in
this pass. Scratch checks (unlogged, not in the packet): reordering the MIR-level blocks of `claim_bytes_read`, of
`[T; N]::decode` and of the closure in the unoptimized IR did not change the output. So the difference is in IR
structure, not in source block order.

## Post-link input order (run 4)

`--prelink-order` rebuilds the `is_some` variant the same way and takes the ThinLTO **post-link input**
(`sig.sig.*-cgu.0.rcgu.thin-lto-after-import.bc`, the per-crate pre-link pipeline output after import).
It names the values with `opt -passes=instnamer` and replays the post-link pipeline itself with
`opt -passes='thinlto<O3>'` followed by `llc -O3 -relocation-model=pic`:

| post-link input given to `opt` | diffs vs `0x5821540` outside direct-call rel32 fields |
| --- | --- |
| as built (control: the replay gives the same `[20, 22, 23]` residual as rustc) | `[20, 22, 23]` |
| entry false successor (`bb6`, the no-limit preheader) moved to just after the `LimitExceeded` Err block (`bb18`) | none |

**Observation (offline.log):** the 3-byte residual is already decided in the post-link input. Moving one
block there, from right after the entry to between the Err block and the limit-ok block, gives the #115
body up to the four call displacements. The scripted `no_lto` negative (448/479, `[20, 22, 23]`) agrees
that ThinLTO is not the cause. So the shape comes from the per-crate (pre-link) pipeline acting on the
caller crate's monomorphization. An IR edit is not a source, so this is still no byte claim.

## Results and limitations

- Exact extent reproduced for 0x5821540 (479 B) with 3 non-relocation byte diffs; the block-order
  proof isolates them to one IR block position (still no byte claim: an IR edit is not a source). The 540 B
  CGU 1 copy (0x2cd7d90) shares the same first-check bytes; its ThinLTO tail-merge context was
  not rebuilt here.
- No gate requested. The serialization identity gate remains false.
- Next question: does an upstream-structured decoder (generic `C: Config` with a runtime
  `limit()` and a `context` field, `Decoder` trait with `reader()`), compiled as a separate
  crate the way the fork is, put the limit block first and give `cmp dword,1; jne` together with
  `cmp qword,0; je`?
