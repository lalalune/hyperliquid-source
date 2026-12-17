# RE-005 action-wire · rayon collect helpers around the recovery collector

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Follows the [collector source-shape packet](../RE-005-node115-recovery-collector-shape/README.md),
which reproduces the collector 0x3713300 with rayon 1.10.0 up to one swapped
store pair. This packet compares the nine rayon functions that sit around it.

## Reproduce from repository root

```sh
d=research/work-items/RE-005-node115-collector-bridge-helper
python3 -B "$d/check.py" | diff - "$d/check.log"
python3 -B "$d/check.py" --write   # rewrites bodies.bin and records.json byte for byte
cd "$d" && sha256sum -c MANIFEST.sha256
```

Static only. `check.py` reads the pinned ELF as data and checks its digest. It
builds `rayon/` offline (`cargo +1.95.0 build --release --offline --locked`;
rayon 1.10.0 and rayon-core 1.12.1; opt-level 3, overflow checks, 16 codegen
units, `lto = "thin"`, staticlib). `rayon/src/lib.rs` is byte-identical to
the collector packet copy, and `tags.rs` comes from that packet `variants.py`.
One target (0x36da520) is built from a second copy, `rayon-cgu1/`: the same
`src/lib.rs` except that the `#[global_allocator]` moves into a path crate
`galloc/`, and the main crate uses `codegen-units = 1`. See "Second build" below.
It then compares, for each function:

1. the `.text` bytes, masking only the 4-byte fields that carry a candidate relocation;
2. each relocation destination in the target: call targets, GOT slots (resolved through
   `R_X86_64_RELATIVE`), and referenced data. Data bytes must be equal. For
   `core::panic::Location` records, the line and column must be equal and the path
   below `rayon/src/` must be identical; the path pointer and length are masked;
3. the CFI rows (`readelf --debug-dump=frames-interp`, pc rebased);
4. the LSDA, decoded with `tools/foundation_lsda_call_site.py` and compared raw.

## Results (check.log)

| Target | Function | Bytes | Outside relocations | CFI | LSDA |
|---|---|---:|---:|---|---|
| 0x3ebdd10..0x3ebdf64 | `rayon::iter::plumbing::bridge_producer_consumer::helper` (collect instance) | 596 | 552/552, 11 fields | 16/16 rows | none in either |
| 0x3657d50..0x3657e80 | `<CollectReducer as Reducer<CollectResult<T>>>::reduce` | 304 | 260/260, 11 fields | 12/12 rows | 48 bytes raw-equal |
| 0x36d1860..0x36d18e0 | `drop_in_place::<CollectResult<Result<Address, Error>>>` | 128 | 112/112, 4 fields | 8/8 rows | 24 bytes raw-equal |
| 0x37bd9c0..0x37bda40 | `<CollectResult<T> as Drop>::drop` (same Item; non-promoted `&mut self` copy, calls 0x36dae30 per initialized element) | 128 | 112/112, 4 fields | 8/8 rows | 24 bytes raw-equal |
| 0x36d45c0..0x36d46d1 | `drop_in_place::<UnsafeCell<JobResult<CollectResult<Item>>>>` | 273 | 245/245, 7 fields | 12/12 rows | 4 call sites, raw-equal |
| 0x3d14070..0x3d14181 | `drop_in_place::<StackJob<SpinLatch, join_context::call_b<CollectResult<Item>, helper ...>, ...>>` | 273 | 245/245, 7 fields | 12/12 rows | 4 call sites, raw-equal |
| 0x3cff390..0x3cff557 | `drop_in_place::<StackJob<SpinLatch, Registry::in_worker_cross<join_context<helper ...>> closure, ...>>` | 455 | 407/407, 12 fields | 18/18 rows | 8 call sites, raw-equal |
| 0x3f30f00..0x3f310d7 | `drop_in_place::<StackJob<LatchRef<LockLatch>, Registry::in_worker_cold<join_context<helper ...>> closure, ...>>` | 471 | 423/423, 12 fields | 18/18 rows | 8 call sites, raw-equal |
| 0x36da520..0x36da6e7 | `drop_in_place::<JobResult<(CollectResult<Item>, CollectResult<Item>)>>` (built from `rayon-cgu1/`) | 455 | 407/407, 12 fields | 18/18 rows | 8 call sites, 56 bytes raw-equal |

Relocation destinations (observed in the target):

- The helper calls 0x3713300 at +0x8f, so the collector is the folder this helper
  drives. It calls `reduce` at 0x3657d50, `rayon_core::registry::in_worker`
  at 0x3b913e0, a `FnOnce::call_once` at 0x5bbd780 (TLS worker lookup) and
  `global_registry` through the GOT slot 0x64e4e70 (to 0x5bbc210).
- `reduce` and the drop call the `Error` drop at 0x36dae30 (842-byte FDE). The
  candidate uses a 6-byte `drop_error` stand-in, so that callee is not compared.
- Panic shims through the GOT: `panic_fmt` 0x1680e80 (44 bytes), `panic` 0x1680e60
  (18), `panic_const_add_overflow` 0x1681da0 (25), `panic_in_cleanup` 0x1680cab (20).
  The candidate symbols have the same sizes.
- Data: `"mid > len"` at 0x7a160f and `"assertion failed: index <= len"` at 0x79c4bf
  are byte-equal. The Locations are `src/slice/mod.rs:843:40`,
  `src/iter/collect/consumer.rs:97:13`, `:180:17` and `:181:17`. Their target paths
  begin with `/home/ubuntu/hl/code_Mainnet/z_vendor/rayon/`.

## Second build (rayon-cgu1/)

Observation (check.log and exploration): with the 16-CGU build, the 455-byte JobResult
drop has the same size as 0x36da520 but differs in one landing pad. At +0x179 the
target loads `[r14+0x20]` and `[r14+0x30]` (start and initialized length) and calls
0x36d1860, the argument-promoted `drop_in_place::<CollectResult<Item>>` matched
above; the 16-CGU candidate passes `r14+0x20` to `<CollectResult as Drop>::drop`
instead (25 non-relocation bytes differ, most from the resulting one-byte shift).
With `codegen-units = 1` that landing pad matches, but the jemalloc `sdallocx` path
is no longer inlined into the `Box<dyn Any + Send>` drops (423 bytes instead of 455).
Moving the global allocator into its own crate keeps that path inlined. The
result matches outside relocations, with all 12 relocation destinations, the CFI
rows and the 56-byte LSDA equal. In that build the other eight targets do not all
match (helper and reduce change), so the first build stays for them.

Inference: in #115 the `CollectResult` drop glue already contained its inlined
`Drop::drop` when the JobResult drop was optimized (they shared a module before
ThinLTO), while the allocator lived in another module. The two builds model that
partitioning; neither claims the CGU layout of the real crate. Unknown: the #115
codegen-unit count and module list.

## Observations from exploration (not in check.log)

- With `lto = false` the helper instance is 584 bytes and differs in 26
  instructions: rayon-core `current_num_threads` (TLS worker, registry,
  `[+0x208]`) stays out of line. ThinLTO inlines it as in the target. This is
  consistent with the ThinLTO build recorded by the RE-015 constants packet.
- The other helper instance in the build (706 bytes) has no counterpart at this address.
- With ThinLTO the collector 0x3713300 still differs only in the nonce and expiry
  store order. ThinLTO, a callee that reads the context fields, `Option::copied`,
  `From` and `new` constructors and `match` or `map` on expiry do not change that.

## Inference

The three functions are most likely rayon 1.10.0 monomorphisations for
`par_iter().map(F).collect::<Vec<Result<Address, Error>>>()` over 360-byte
signed actions, in the same instance as the collector. The `Error` type is the
418-variant error enum of the earlier packet; its drop glue at 0x36dae30 is not
compared here.

## Limits

Two windows are registered in `research/byte-windows.json` as `vendored-crates` dependency windows allocated to action-wire: `node115-aw-rayon-collect-3ebdd10` and `node115-aw-rayon-collect-3657d50` (source `bodies.bin`, relocation records in `records.json`). The drop at 0x36d1860 is already registered as `node115-action-wire-recovery-36d1860` and is not registered again. A third window, `node115-aw-rayon-collect-37bd9c0` (128 B, `<CollectResult<T> as Drop>::drop` at 0x37bd9c0), was added later; that extent was not registered before. Its two calls go to 0x36dae30, the error drop glue matched in RE-005-node115-error-drop-glue; this rayon candidate only has a stand-in there, so that callee is not claimed here. Dependency windows do not count as first-party bytes, and no gate changes. Callee bodies that differ in size The four JobResult/StackJob drops (0x36d45c0, 0x3d14070, 0x3cff390, 0x3f30f00, 1,472 B) were added after the candidate gained tikv-jemallocator 0.6.0 as the global allocator in its own module: #115 inlines the jemalloc `sdallocx` path for their `Box<dyn Any + Send>` panic payloads. They are registered as `node115-aw-rayon-collect-36d45c0`, `-3d14070`, `-3cff390` and `-3f30f00`; none of these extents was registered before. The four earlier targets still match with the allocator present. The jemalloc callee 0x635de30 (165 B in #115, 152 B here) is not claimed. check.py now accepts a unique long prefix when readelf truncates a relocation-section name. `node115-aw-rayon-collect-36da520` (455 B, JobResult drop at 0x36da520, built from `rayon-cgu1/`) was added later; that extent was not registered before. It calls 0x36d1860 (this packet) and 0x36dae30 (RE-005-node115-error-drop-glue).
(`call_once` 17 vs 19, `global_registry` 242 vs 366, `in_worker` 215 vs 227) are
not compared and earn nothing. The candidate FDE is chosen by its range length
within the defining object. The `Signed`, `Context` and dispatcher types are
stand-ins with the observed offsets.

## Evidence

Change types: non-ui

Test results: `python3 -B check.py` on Linux x86-64, rustc and cargo 1.95.0
(59807616e), GNU binutils readelf/objdump; output is check.log. A second run
reproduces it byte for byte.

Proof of change: nine #115 functions (3,083 bytes) match two reproducible rayon
builds outside relocation fields, with every relocation destination listed
and identical CFI and LSDA.

Runtime logs: check.log. Masks: relocation fields in `.text`; Location path
pointer and length. Nothing else is masked.
