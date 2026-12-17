# RE-007: node 115 rank collection fold 0x3913ec0 and bridge helper 0x3ebd810 (relocation-qualified, rayon dependency)

- Component ID: risk (task RE-007, acceptance issue 3916); dependency vendored-crates (rayon 1.10.0
  code instantiated for a risk closure), so it counts in the vendored-crates table, not as first-party risk credit.
- Target: Linux x86-64 hl-node 115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Windows: complete .eh_frame FDEs 0x3913ec0..0x391403f (383 B) and 0x3ebd810..0x3ebda3a (554 B), both
  newly registered (register.py refuses overlaps; overlaps.py printed nothing after registration).
- Crate: [src/node115-risk-rank-collect](../../../src/node115-risk-rank-collect/) (MIT), rustc 1.95.0,
  indexmap 2.7.1 (rayon feature), rayon 1.10.0, tikv-jemallocator 0.6.0, ThinLTO with codegen-units = 256, -C save-temps, v0 mangling;
  the vendored patch table of src/node115-risk-deficit-collect. The function rank, its account, map and meta
  modules and the stand-in crate risk are the committed sources of
  [RE-007-node115-position-rank](../RE-007-node115-position-rank/README.md), included unchanged by path.
  That harness calls an unsafe stand-in, so this crate does not forbid unsafe code.

## Result

| Window | Function | Bytes | Raw-equal | Relocation fields | Non-relocation differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x3913ec0 | rayon FilterMapFolder<ListVecFolder<(f64, User)>, F>::consume_iter | 383 | 365 | 5 (20 B) | 0 |
| 0x3ebd810 | rayon bridge_producer_consumer::helper<DrainProducer<&User>, FilterMapConsumer<..>> | 554 | 518 | 9 (36 B) | 0 |
| total | | 937 | 883 | 14 (56 B) | 0 |

Both relocation-qualified, not raw-equal. In 0x3913ec0 the 5 masked fields resolve to the IndexMap get
0x4716be0 (registered foundation window), the position rank 0x446b840 (registered risk window), RawVec
grow_one through GOT 0x64e8ca0, _rjem_sdallocx through GOT 0x64df4a0 and _Unwind_Resume. In 0x3ebd810 they
resolve to 0x3913ec0 (this packet), ListVecFolder<(f64, User)>::complete 0x35c3940 (already registered,
foundation node115-i3929-tr-35c3940; not credited here), the rayon-core WORKER_THREAD_STATE accessor
0x5bbd780, global_registry through GOT 0x64e4e70, in_worker 0x3b92090, _rjem_sdallocx, panic_fmt through GOT
0x64df6b8, and two data fields: the string at 0x7d3c9f is "mid > len" and the Location at 0x648f4f8 decodes
to z_vendor/rayon/src/vec.rs:221:35, which is DrainProducer::split_at (slice.split_at_mut(index)) in
rayon 1.10.0. The rebuild compiles the same vendored rayon 1.10.0 vec.rs, whose line 221 column 35 is that
split_at_mut call (offline.log); the names of the rebuild's anonymous data symbols were not compared. verify.py rejects a flipped
non-relocation byte, a one-byte-shifted target window and the unmasked compare for each window (6 negative
controls); verify.py --rebuild reproduces bodies.bin and records.json. With the profile overridden to 16
codegen units (CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16) the rebuild differs (offline.log).

## Observations (binary)

- callers.py: 0x446b840 has exactly two rel32 callers, 0x3913f74 (in this FDE) and 0x3914ebf (in 0x3914de0,
  431 B, unregistered). This FDE has one caller, 0x3ebd879 in 0x3ebd810 (554 B, unregistered).
- The loop walks 8-byte items (pointers to 20-byte users), copies the user to the stack, calls 0x4716be0 with
  (map, &copy), skips misses, then calls 0x446b840(out, asset, side, oracle, meta, user, account) with the
  closure fields +8 and +0x10 dereferenced, and pushes the 32-byte Some payload when the tag dword is 1.
- 0x4716be0 begins with the indexmap single-entry fast path (len == 1: compare the key at entry +0x80) and
  otherwise hashes with the two words at map +0x38/+0x40 (RandomState keys) through 0x4717440.
- 0x3ebd810 calls 0x3913ec0 through fold_with inlined, then copies the 24-byte Vec out of the folder and calls
  0x35c3940 with it: FilterMapFolder::complete is inlined and ListVecFolder::complete is not. Its 5 rel32
  callers are rayon join_context / StackJob closures (offline.log).
- grow_one is reached through the GOT, not by a direct call. rustc does this when an upstream crate already
  instantiated the same Vec growth path; the crate rows provides that instance.

## Inferences and unknowns

- The keys are consumed by value (Vec<&User>::into_par_iter, rayon DrainProducer): the split panic Location in
  0x3ebd810 is rayon/src/vec.rs, so the producer is a Vec drain (into_par_iter or par_drain); which of the
  two is not determined. Over a borrowed slice the rebuild schedules the item load in 0x3913ec0 after the
  folder field loads, unlike the target.
- The copy of the user before the lookup is required for the 20-byte stack copy; why the source copies is unknown.
- Names (ranked, rank, Account, User) are inferred. The map value type only has to match by reference here.
- 0x3914de0 (second rank caller) is NOT matched: it is the rayon slice IterProducer fold_with over
  IndexMap buckets (stride 0x98) with the MapFolder (Bucket::refs) and FilterMapFolder loops inlined, folder
  0x28 bytes, rows (User, (f64, User)) of 0x38 bytes, and its filter closure reaches the rank arguments through
  a second closure. A scratch rebuild reproduces the loop body but keeps fold_with and the consume loop apart.

## Reproduce

```sh
python3 research/work-items/RE-007-node115-risk-rank-collect/verify.py --report
python3 research/work-items/RE-007-node115-risk-rank-collect/verify.py --rebuild   (needs rustc 1.95.0)
python3 research/work-items/RE-007-node115-risk-rank-collect/callers.py 0x446b840 0x3913ec0 0x3ebd810 0x35c3940
python3 -m unittest tests/test_risk_rank_collect_115.py
```

Nothing here runs the captured node.
