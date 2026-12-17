RE-009 node 115: core L1 RocksDB open 0x57c6530 and its shared rust-rocksdb open instance
=========================================================================================

Status: partial. No byte match. This packet pins the call graph of the core L1
(Exchange/Rpc) RocksDB open and explains why it is 2,948 B while the EVM-state
open (0x4524660, 1,147 B, packet RE-009-node115-evm-state-open-rebuild) is short.
It records the rebuild layouts tried and their sizes.

Target: hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (static, checked by verify.py)
-------------------------------------------
- 0x57c6530..0x57c70b4 (FDE 2,948 B) has one direct caller, 0x543e63e (in FDE 0x543e5b0, 451 B).
- The function contains an inlined copy of the rust-rocksdb 0.21 open path:
  - the outlive Vec is collected by 0x5b9ae60 from Once(opts.outlive) chained with an empty
    ColumnFamilyDescriptor slice (literal ptr/len 8/8 stored at rsp+0x198/rsp+0x1a0);
  - to_cpath (to_string_lossy, CString::new, Failed-to-convert-path-to-CString format path);
  - fs::create_dir_all as DirBuilder { mode 0x1ff, recursive 1 } at 0x57c6957;
  - open_raw is a direct call to 0x5828940 with three arguments: out, Options.inner
    (loaded from rsp+0x98) and the cpath. There is no access-type argument;
  - the cf map is collected by 0x5c409d0; the path is copied (malloc + memcpy, to_path_buf).
- 0x5828940 (FDE 238 B) calls GOT slot 0x64e6f90 (relocated to 0x5d33cb0) as its first call,
  with (Options.inner, cpath, &err). This is open_raw with AccessType::ReadWrite folded and the
  arguments promoted. Its only direct callers are 0x57c69b4 (core open) and 0x5828483.
- 0x5828483 lies in FDE 0x5828160..0x58287c0 (1,632 B). That function calls 0x5b9ae60,
  0x5828940 and 0x5c409d0 once each, like the inlined copy. Its only direct caller is
  0x5a65489, inside the 20,837 B function 0x5a64aa0.
- 0x5b9ae60 (643 B) has exactly the two callers 0x57c683b and 0x5828228.
  0x5c409d0 (416 B) has five callers: 0x2a0df4a, 0x2a0e4f5, 0x3d5faad, 0x57c6a50, 0x5828615.
- 0x5a64aa0 (sole direct caller of 0x5828160) is an async fn poll body (verify.py, ASYNC CALLER
  PASS): it loads the state byte at [rsi+0x1d] and jumps through the 32-bit table at 0x939598.
  Arm 1 (0x5a65665) and arm 2 (0x5a65658) pass Location 0x64b86a8 to the helpers 0x1681e60 and
  0x1681e80. These helpers pass the static strings "`async fn` resumed after completion" and
  "`async fn` resumed after panicking" (template length word 2*len+1: 0x47, 0x45). The Location
  is node/src/gossip_config.rs:285:35.
- Constants in the core open: default cache 0x4000 MiB (16 GiB), block size 0x8000,
  write buffer 0x8000000, create_if_missing 1, guard/path builder direct call 0x5a007c0.

Inferences
----------
- The outlive closure (cf.options.outlive.clone()) is generic over the enclosing
  open_cf_descriptors_internal<P, I>. A single Vec::from_iter instance (0x5b9ae60) shared by
  0x57c6530 and 0x5828160 therefore means both run the same <P, I> instance. 0x5828160 is most
  likely the exported DB::open::<P> (open -> open_cf -> open_cf_descriptors_internal inlined),
  called across codegen units from 0x5a64aa0. The core open got its own inlined copy of the same
  instance. That is why it is 1.8 KiB longer than the EVM-state open, which calls its multi-CF
  path out of line (0x3d5ed10).
- P reads the Arc payload at +0x18 (ptr) and +0x20 (len), so it is a borrowed PathBuf or Path.
  The model uses a borrowed PathBuf. A borrowed Path is not excluded.
- 0x5a64aa0 is an async fn (unresumed/returned/poisoned states 0/1/2 match the rustc coroutine
  layout) from node/src/gossip_config.rs that opens a RocksDB through the same DB::open::<P>
  instance. What it opens is not identified.
- Why the instance exists: probe.py builds model/async_probe.rs (rustc 1.95.0, rocksdb 0.21.0,
  ThinLTO, codegen-units 256) twice. With an async fn body calling DB::open::<&PathBuf>, the
  instance is its own External mono item. With only a sync caller it is absent, and open_cf is
  the outermost rocksdb instance. So an async caller is enough to give the target an exported
  DB::open copy, while a sync opener such as 0x57c6530 gets the body without a DB::open call.
  This is consistent with the target. It does not by itself reproduce why the target folds
  the multi-CF path inside 0x5828160 (the probe does not compare machine code).

Unknowns
--------
- Which rustc codegen-unit layout gave this inlining: open_cf inlined into 0x57c6530 while
  open_raw and both collects stay outlined and shared with an exported copy.
- The C entry name at 0x5d33cb0 is not asserted here (the profiles packet names rocksdb_open).

Rebuild measurements (rustc 1.95.0, rocksdb 0.21.0, ThinLTO, opt-level 3, overflow checks)
-------------------------------------------------------------------------------------------
Model: model/lib.rs. Harness: same as the EVM-state packet (empty librocksdb.a,
unresolved C symbols ignored). Sizes are of the open_core text section:

| layout | open_core | notes |
| --- | ---: | --- |
| in the EVM model crate, codegen-units 256 | 1,139 B | open_cf instance in another CGU, called |
| same crate, codegen-units 2, 3, 4, 6, 8, 16 | 1,137 to 1,140 B | never inlined |
| same crate, -C llvm-args=-import-instr-limit=1000 or 5000 | 1,139 B | ThinLTO import does not inline it |
| own crate, codegen-units 1, single user | 3,765 B | open_cf, open_raw and the outlive collect all inlined |
| own crate, codegen-units 1, plus open_other on the same instance | 1,143 B | open_cf outlined (2,409 B, open_raw inlined) |
| own crate, codegen-units 4, plus open_other | 1,140 B | open_cf outlined |
| target 0x57c6530 | 2,948 B | open_cf inlined, open_raw and collects outlined and shared |

None of these layouts gives the target shape, so no instruction-level comparison is claimed.

Reproduce
---------
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-node115-core-l1-open-instance-sharing/verify.py
    python3 research/work-items/RE-009-node115-core-l1-open-instance-sharing/probe.py   (needs cargo +1.95.0, offline registry)

offline.log holds the raw output of both commands.

Next step
---------
Model the second caller as an async fn (see probe.py) and get a layout where the exported
DB::open::<&PathBuf> copy has open_cf and open_cf_descriptors_internal inlined with the CF path
folded (1,632 B), while open_core still inlines its own copy. For example, put the second caller in a
large module so CGU merging joins the rocksdb generic CGU with the open_core module. Then
compare instruction by instruction with the method of the EVM-state packet.
