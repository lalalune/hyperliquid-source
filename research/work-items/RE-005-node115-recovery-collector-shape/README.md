# RE-005 action-wire · recovery collector source shape at 0x3713300

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 25afd83d6eb1256913cc39ac42958bb3cf647c44. Follows the
[recovery collector packet](../RE-010-node115-action-recovery-collector/README.md),
which left 0x3713300..0x3713523 (547 bytes) unmatched against a 529-byte candidate.

## Reproduce from repository root

```sh
d=research/work-items/RE-005-node115-recovery-collector-shape
python3 -B "$d/variants.py" --sweep | diff - "$d/offline.log"
python3 -B "$d/rayon_build.py" | diff - "$d/rayon.log"
cd "$d" && sha256sum -c MANIFEST.sha256
```

Static only. `variants.py` reads the pinned ELF, checks its digest, disassembles
the window with objdump and compiles independent Rust with rustc 1.95.0
(`--edition=2021 -Coverflow-checks=yes`, flags per row). It reuses the
418-variant error enum generator from `check.py` of the earlier packet.

## Observations

- The callee 0x36c2050 (FDE 0x36c2050..0x36c2f99, 3913 bytes, no LSDA)
  dispatches on `action[0] - 0x86` through the table at 0x79a9f0. Every
  inspected arm either stores the constant tag 0x1a2 (`Ok`) to the result at
  0x36c2927, forwards a sub-result tag that was first compared against 0x1a2
  (common exit 0x36c2f8a), or calls 0x36aadf0 with the same result
  pointer at 0x36c208b. No instruction in the FDE uses the immediate 0x1a3 (419).
- The collector assertion location is `rayon/src/iter/collect/consumer.rs`
  line 126 column 9 (earlier packet), the `CollectResult::consume` capacity check.
- Rebuilding with the callee returning `Result<Address, Error>` (`Item`) and the
  loop written as the rayon default `Folder::consume_iter` over
  `slice::Iter<Signed>.map(&F)` still emits `cmp WORD PTR [rsp+0x20],0x1a3`
  directly after the call. That compare is the `Option<Item>` niche test of
  `Map::next`: LLVM cannot see that the opaque callee never writes 419.
- offline.log rows (handwritten models): all three source shapes (`prior-option-callee`,
  `map-item-inlined`, `rayon-consume-iter`) at opt-level 3 have the same
  mnemonic-sequence distance to the target (10) and differ from it only in
  register and spill-slot assignment. opt-level 2 reaches 547 bytes by
  coincidence but has 23 mnemonic-sequence changes. `-Ctarget-cpu=x86-64-v2` and
  `-Ccodegen-units=1 -Cdebuginfo=2` leave the code unchanged.
- The residual (listed in offline.log): the target spills the `&F` closure
  pointer to [rsp+0x18] and reloads it each iteration, keeps the hoisted
  context-vault address `lea rbp,[rsp+0xa8]` live across the call, and uses
  r13 for the output slot pointer. Every handwritten candidate instead keeps `&F` in r13,
  rematerialises the `lea` inside the loop and uses rbp for the slot. The
  target has two more instructions (113 vs 111) and 17 more bytes than the
  530-byte GOT-call candidate.
- The sweep over all 6 x 6 `Context` declaration and literal orders, with and
  without `repr(C)`, gives 42 builds that satisfy the observed offsets
  (expiry 0, nonce 16, vault 24) and 30 rejected by the layout assertion.
  None changes the register assignment: distances 31, 33 and 34 only.

## Real rayon 1.10.0 build

`rayon_build.py` builds `rayon/` (rayon 1.10.0 and rayon-core 1.12.1 as
established by the vendor census; release profile opt-level 3, overflow
checks, 16 codegen units, no LTO; staticlib) with cargo `--offline --locked`
and compares the one `rayon::iter::plumbing::Folder::consume_iter` instance.
The binary names `z_vendor/rayon/src/iter/collect/consumer.rs`, so the
vendored copy is used there. Result (rayon.log): 113 of 113 instructions,
identical register and spill-slot assignment, and a single swapped pair:
the target stores the nonce (`mov [rsp+0xa0],rax`) before the expiry
(`movaps [rsp+0x90],xmm0`), the build stores expiry first. The build is 547
bytes, the same as the target. An earlier revision was 548 bytes because the
`Error` drop called the undefined extern `release` through the GOT (`ff 15`,
6 bytes) where the target calls the local drop 0x36dae30 directly (`e8`, 5
bytes, call at window offset 0x204). The `Drop` impl now calls a local
`#[inline(never)] drop_error`, which gives the direct form; the instruction
lengths then agree at all 113 positions (capstone length comparison).

With the handwritten model above, LLVM inlined the consumer differently and
kept the closure pointer in a register. With real rayon, `MapFolder::consume_iter`
inlines into `bridge_producer_consumer::helper` and the `CollectResult`
instance stays out of line, as in the target: its only direct caller is
0x3ebdd9e inside the 596-byte FDE 0x3ebdd10..0x3ebdf64, which passes
`&CollectResult` in rsi and `{begin, end, &F}` in rdx.

The literal order with `vault` before `nonce` was chosen by a 72-build sweep
(decl and literal permutations, with and without `repr(C)`) during
exploration: orders with `nonce` before `vault` give 5 or 6 changed
instructions, the rest give 2. `Context::new` argument orders, `.clone()`,
a `Signed` method, let bindings, a public or `no_mangle` callee, `Copy` and
a `&Context` argument did not remove the swapped pair.

Further probes on the 547-byte build (exploration, not in the logs; same
toolchain and flags):

- Optimised IR of the instance: `memcpy` of the 21-byte vault, `load i64`
  nonce, `load <2 x i64>` expiry, `store <2 x i64>` expiry, `store i64`
  nonce. The target needs both loads first and the nonce store first.
- Declaring `nonce` before `expiry` in a `repr(Rust)` `Context` (layout
  unchanged) emits load/store nonce, then load/store expiry: the store order
  follows declaration order but the loads interleave (2 or 3 changed
  instructions). All 18 combinations of the three nonce-first declarations
  with the six literal orders stay at 2 or 5 changed instructions.
- `let` temporaries in both orders, a tuple destructure, `*a` destructure and
  an inline `Signed::ctx` method in both declaration orders: 2 or 3 changed
  instructions.
- `expiry` as `[u64; 2]`, `nonce` as `[u8; 8]`, `[u64; 1]` or `(u64,)`: 2
  changed instructions; `Option<NonZeroU128>` changes the layout (115
  instructions).

## Inference

The function is most likely the monomorphised rayon
`<CollectResult<Result<Address, Error>> as Folder>::consume_iter` for
`Map<slice::Iter<Signed>, &F>`, where `F` captures the chain byte by
reference and calls the dispatcher with `&action`, the chain byte, a
by-value context and `&signature`. The 419 stop path is then reached only
when the dispatcher returns that value, which the inspected arms do not
do. This narrows the open reading of 419 as a signer-emitted stop in the
earlier packet. It is not proven for every result reached through
0x36aadf0 or the forwarded sub-results.

## Unknowns

- Which source form orders the nonce store before the expiry store. The
  handwritten-model register difference is explained by the real rayon
  inlining split above.
- Whether the results of 0x36aadf0 or the forwarded sub-results can carry tag 419.

## Evidence

Change types: non-ui

Test results: `python3 -B variants.py --sweep` and `python3 -B rayon_build.py` on base 25afd83d6eb1256913cc39ac42958bb3cf647c44, Linux
x86-64, rustc and cargo 1.95.0, GNU objdump. Outputs are offline.log
and rayon.log; second runs reproduce both byte for byte.

Proof of change: The earlier collector packet stays unmatched (547 target
bytes, best 529). With the real rayon 1.10.0 instance the same window is
547/547 bytes and 113/113 instructions of equal length with one swapped independent store pair; the
handwritten models stay at mnemonic-sequence distance 10. An
`Item`-returning callee yields the 419 compare in both.

Runtime logs: offline.log and rayon.log. Masks: direct branch and call targets,
RIP displacements, GOT versus direct call form (the rayon row no longer
needs this mask: its call forms and instruction lengths match); nothing
else is masked.

## Limits

No byte-identical or normalized match is claimed: the store pair differs and
no mask covers it. No window is registered and no gate changes. The
dispatcher, context and signature types are stand-ins with the observed
offsets. Next: find the source form that orders the nonce store first (for
example a context type built in a separate crate or a different `expiry` type).

