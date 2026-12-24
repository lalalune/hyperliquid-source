# RE-010 (`#3914`): assets in-place collect at 0x5960e20

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
The node was read, never run. No acceptance gate changes.

## Result

The complete 786-byte function `[0x5960e20, 0x5961132)` (one `.eh_frame` FDE) is rebuilt from `probe/` with
rustc 1.95.0 ThinLTO. **734 of 734 bytes outside the 13 relocation fields are equal** (742 raw-equal), and
every relocation field resolves to the #115 destination listed in `records.json` and printed by `verify.py`.
Commands and output are in [offline.log](offline.log). The window is newly registered under `assets`
(`research/byte-windows/assets-i3914-collect-5960e20.json`). One build device is used (see below).

## What the function is

`alloc::vec::in_place_collect::from_iter_in_place` for `Vec<Src>::into_iter().map(closure).collect::<Vec<Row>>()`.
Both element types are 72 bytes, so the source buffer is reused. The closure is inlined:

- coin name: the asset id is split into `id / 10000` (compared with the context dex at `+0x50`) and
  `id % 10000` (index into the context asset vector at `+0x8/+0x10`, 32-byte assets). The name `String` is
  cloned (`__rust_alloc` through GOT 0x64df480, then `memcpy`), or left empty when the lookup fails.
- size: `0.0` when the raw size is 0, otherwise `size as f64 / TABLE[asset.sz_decimals]`. The asset is looked
  up again and unwrapped (panic Location `l1/src/perp_meta.rs:163:38`, read from #115). TABLE is the 256-entry
  `f64` table at `0x91ea50` (1, 10, 100, ..., each entry the previous one times 10.0); the probe builds the same
  2,048 bytes and `verify.py` compares them.
- notional: `ntl as f64 / 1e6` (constant at `0x4599a0`, compared).
- the price is copied, and the 20-byte user is copied out of a two-variant enum at source `+0x24`.

On unwind it calls the registered drop glue `0x5958a60` (`InPlaceDrop<Row>`) and then frees the source buffer.
Its one caller is `0x51fc8f0` (registered under exchange in RE-004-i3908-p02b-event-writers).

## Owner

The owner table (RE-001 owners.tsv.gz) gives `component:assets` (rule `inlined-location`), and the only
Location in the body names `l1/src/perp_meta.rs`. The window is registered under `assets`.

## Observed and inferred

- OBSERVED: element sizes (72-byte source and output rows, 32-byte assets), field offsets, table contents,
  the constant, the Location and every callee.
- INFERRED, names invented: `Src`, `Leg`, `Row`, `Asset`, `Ctx`, `POW10`, `conv`. The source row is modelled
  as `repr(C)` (u64 asset, i64 ntl, i64 sz, f64 px, a 28-byte two-variant enum holding a u32 and the user,
  12 padding bytes). Without `repr(C)` rustc reorders the fields and the enum copy differs. Asset is `repr(C)`
  with `sz_decimals` at `+0x1d`. What the fields mean beyond what the code does is not established.
- Source shape: `let d = TABLE[..]; size as f64 / d` gives the #115 instruction order; dividing in one
  expression moves the `cvtsi2sd` (seen in diagnostic builds, not in `cases.py`).

## Build device (context compensation, not a #115 flag)

`verify.py` builds with `-Cllvm-args=-import-instr-limit=160`. In #115 the drop glue `0x5958a60` takes
`&InPlaceDrop` (the guard is spilled to `rsp+0x50`), so LLVM argument promotion did not rewrite it. Diagnostic
builds of this probe (not part of the recipe) showed: the glue is a local copy in the unit of
`from_iter_in_place`; it is not promotable before linking and is promoted after linking unless it is
exported; it is exported (it gets a `.llvm.` suffix) once `from_iter_in_place` is imported into the module of
its caller. The probe `from_iter_in_place` has 143 IR instructions before linking, over the default import
limit of 100, so a limit of 160 stands in for whatever makes #115 import it (its caller `0x51fc8f0` lies in
another unit of #115). docs/TOOLCHAINS.md already records that harness import thresholds are context
compensation. The real cause in the node is not established.

`cases.py` gives the controls: the default limit and a limit of 120 give 728 bytes (promoted glue, smaller
frame), and opt-level 2 gives 770 bytes.

## Files

- `probe/`: the source (MIT) and lock file; jemalloc crates come from repo-relative vendored paths.
- `verify.py`: builds, compares and checks every relocation field; `--write` refreshes `body.bin` and
  `records.json`.
- `cases.py`: negative controls.
- `body.bin`, `records.json`: the compiled bytes and the comparison with its relocation fields.
