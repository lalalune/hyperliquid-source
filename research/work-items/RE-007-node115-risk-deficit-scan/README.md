# RE-007: node 115 deficit scan fold_with 0x3914420 and bridge helper 0x3ebf2d0 (relocation-qualified, rayon dependency)

- Component ID: risk (task RE-007, acceptance issue 3916); dependency vendored-crates (rayon 1.10.0
  code instantiated for a risk closure), so it counts in the vendored-crates table, not as first-party risk credit.
- Target: Linux x86-64 hl-node 115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim status: observation (byte comparison of two complete FDEs); the source names, the closure
  shape and the padded Account layout are inferences, see below.
- Windows: complete .eh_frame FDEs 0x3914420..0x3914673 (595 B) and 0x3ebf2d0..0x3ebf59a (714 B), both
  newly registered in research/byte-windows/fp-risk.json (register.py refuses overlaps).
- Scope: these two functions only. The caller chain above the helper (0x3d9bdf0, 862 B, called only
  from 0x3c6df60) is not claimed.
- Crate: [src/node115-risk-deficit-scan](../../../src/node115-risk-deficit-scan/) (MIT), rustc 1.95.0,
  indexmap 2.7.1 (rayon feature), rayon 1.10.0, rayon-core 1.12.1, tikv-jemallocator 0.6.0, ThinLTO,
  13 codegen units for the recon crate and 256 for every dependency (`[profile.release.package."*"]`),
  -C save-temps, v0 mangling; the vendored patch table and Cargo.lock of
  [src/node115-risk-rank-scan](../../../src/node115-risk-rank-scan/) (only the local path crates
  differ). The margin model is the committed source of src/clearinghouse and
  [src/node115-risk-available-margin](../../../src/node115-risk-available-margin/) included unchanged by path.

This is the item the issue lists as "0x3914420 (595 B)" and the twin of the rank scan rebuilt in
[RE-007-node115-risk-rank-scan](../RE-007-node115-risk-rank-scan/README.md): the same rayon scan over
every IndexMap account, with UserState::margin_deficits 0x3beb390 in place of the position rank.

## Result

| Window | Function | Bytes | Raw-equal | Relocation fields | Non-relocation differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x3914420 | rayon IterProducer<Bucket<User, Account>>::fold_with(MapFolder<FilterMapFolder<ListVecFolder<(User, Vec<Deficit>)>, F>, Bucket::refs>) | 595 | 564 | 8 (32 B) | 0 |
| 0x3ebf2d0 | rayon bridge_producer_consumer::helper<IterProducer<Bucket<User, Account>>, MapConsumer<FilterMapConsumer<ListVecConsumer, F>, Bucket::refs>> | 714 | 678 | 9 (36 B) | 0 |
| total | | 1309 | 1242 | 17 | 0 |

Both relocation-qualified, not raw-equal. Every masked field resolves to a plausible target
(verify.py --report, offline.log):

- 0x3914420: UserState::margin_deficits 0x3beb390 (registered risk window
  node115-risk-available-margin-deficits-3beb390), RawVec<(User, Vec<Deficit>)>::grow_one through GOT
  0x64e8c98 (its only GOT caller in #115 is this fold, 0x391456e), _rjem_sdallocx through GOT 0x64df4a0
  (two sites), panic_in_cleanup through GOT 0x64df4c0, _Unwind_Resume 0x63f0a50, and two drop glues of
  the ListVecFolder: 0x36d2c20 and 0x38eeba0 (registered foundation windows). These are two 132-byte
  copies of one drop glue; their bodies differ only in a RIP-relative displacement. The rebuild also
  calls two copies, one promoted from another codegen unit (.llvm suffix) and one local to the fold's
  unit, so each masked symbol still selects one address.
- 0x3ebf2d0: 0x3914420 (this packet), ListVecFolder<(User, Vec<Deficit>)>::complete 0x35c3320
  (registered foundation window node115-i3929-hse-35c3320, not credited here), the rayon-core
  WORKER_THREAD_STATE accessor 0x5bbd780, global_registry through GOT 0x64e4e70, in_worker 0x3b90fb0
  (registered foundation window node115-deps-wave-join-3b90fb0), _rjem_sdallocx, panic_fmt through GOT
  0x64df6b8, and two data fields: the string at 0x7a160f ("mid > len") and the Location 0x646f030
  (rayon slice/mod.rs:843:40, IterProducer::split_at), the same two the rank-scan helper 0x3ebe180 uses.

verify.py checks each window is the complete FDE, recomputes the comparison, requires every masked
symbol to select one address, and rejects a flipped non-relocation byte, a one-byte-shifted target
window and the unmasked compare for each window (6 controls) plus the 5 expected call targets in
EXPECTED_TARGETS (11 controls in all). tests/test_risk_deficit_scan_115.py adds a flip of the last
unmasked byte. verify.py --rebuild reproduces bodies.bin and records.json (offline.log).

## Observations (binary)

- callers.py (from the rank-collect packet): 0x3914420 has one rel32 caller, 0x3ebf349 in 0x3ebf2d0.
  0x3ebf2d0 has 5 rel32 callers: rayon join closures 0x35c67e0, 0x35c7460, 0x371ebb0, 0x3b85570 and
  0x3d9bdf0 (only caller 0x3c6df60). 0x35c3320 and 0x3b90fb0 each have one caller, in 0x3ebf2d0.
- 0x3914420 walks 0x98-byte buckets: the value at +0, the 20-byte user key at +0x80. It copies the user
  to rsp+0x50 and stores the bucket pointer at rsp+0x68 (the same (User, &Account) stack pair as the
  rank scan), then calls 0x3beb390 with (sret out, &account, &user copy, byte [params+0], byte
  [params+1], oracle, store on the stack). The folder word at +0x18 points to the filter closure, whose
  first word points to (&params, oracle, store).
- After the call: an empty result is freed (sdallocx of cap*0x30) and skipped; a result whose cap is
  0x8000000000000000 (`neg; jo`, the None niche of Option<(User, Vec<Deficit>)>) is skipped; otherwise a
  0x30-byte row is pushed: the user re-read from bucket +0x80 at +0, the Vec (cap, ptr, len) at +0x18.
- 0x3ebf2d0 keeps fold_with and ListVecFolder::complete out of line and inlines MapFolder::complete,
  FilterMapFolder::complete and the LinkedList reduce. It is 96 bytes longer than 0x3ebe180 because the
  reduce has to drop the nested Vec<Deficit> of each row (the `call *%r15` sdallocx loops).

## Inferences and unknowns

- Account layout: the bucket stride 0x98 and the key at +0x80 imply a 0x78-byte value. am::UserState
  is 0x50 bytes, so the stand-in Account adds 0x28 bytes of padding (`rest: [u64; 5]`). What #115
  keeps in those bytes is not established; the fold never reads them. With `rest: [u64; 6]` the
  stride becomes 0xa0 and the key moves to +0x88, and the fold no longer qualifies (form C6 in
  offline.log).
- Crate placement: in #115 the fold calls 0x3beb390 with a direct rel32 call but grow_one through the
  GOT. In a rustc 1.95.0 build, calls to functions of an upstream rlib go through the GOT, and so do
  shared generic instances from upstream crates. So the row type (and Deficit) come from an upstream
  crate, while margin_deficits is local to the fold's crate. The rebuild reproduces this with an
  upstream `state` crate that holds the margin model and the push instance, and a local
  `scan::deficits` stand-in that delegates to the model. When the fold called the upstream
  margin_deficits directly, that call went through the GOT and the fold was 126 B or 67 B at every
  tested unit count (exploration with an earlier 0x80-byte Account, quoted in offline.log). The body of the local stand-in is not compared; the
  registered model of 0x3beb390 is [RE-007-node115-margin-folds](../RE-007-node115-margin-folds/README.md).
- Closure form: C (committed: `let entry = (*user, account); let d = find(&entry.0, entry.1); if
  d.is_empty() { None } else { Some((entry.0, d)) }`) matches. At 13 units form E
  (`(!d.is_empty()).then(..)`) gives a 570 B fold and F (no stack pair, user passed straight from the
  bucket) a 560 B fold; both still give the matching helper. Other forms were not tried, so C is the
  only tested form that reproduces both windows, not a unique one.
- The codegen-unit count is a proxy for #115's partitioning: only 13 recon units gave both target
  sizes among the tested counts (2, 4, 8, 12, 13, 14, 15, 16 during exploration; 12, 13, 14 and 256
  archived in offline.log). At 12, 14 and 256 units fold_with is 125 B and calls a separate
  FilterMapFolder::consume_iter.
- Names (deficits_all, deficits, Params, Account) are inferred. Params is (MarginRequirement, NonZeroU8)
  read as two bytes; what the result map built from the rows is used for is not established here.

## Not matched

- The join closures and 0x3d9bdf0/0x3c6df60 above the helper are not reconstructed or registered here.

## Reproduce

```sh
python3 research/work-items/RE-007-node115-risk-deficit-scan/verify.py --report
python3 research/work-items/RE-007-node115-risk-deficit-scan/verify.py --rebuild   (needs rustc 1.95.0)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=12 python3 research/work-items/RE-007-node115-risk-deficit-scan/verify.py --rebuild   (negative: differs)
python3 research/work-items/RE-007-node115-risk-deficit-scan/experiments.py C,E,F 12,13,14,256
python3 research/work-items/RE-007-node115-risk-deficit-scan/experiments.py C6 13
python3 research/work-items/RE-007-node115-risk-rank-collect/callers.py 0x3914420 0x3ebf2d0 0x35c3320 0x3b90fb0 0x3d9bdf0
python3 -m pytest -q tests/test_risk_deficit_scan_115.py
```

callers.py reads work/index/node-115-fde.tsv (`python3 tools/fde_extents.py --release 115 --output-dir work/index`).
Nothing here runs the captured node.
