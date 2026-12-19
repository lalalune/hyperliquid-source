# RE-007: node 115 rank scan fold_with 0x3914de0 and bridge helper 0x3ebe180 (relocation-qualified, rayon dependency)

- Component ID: risk (task RE-007, acceptance issue 3916); dependency vendored-crates (rayon 1.10.0
  code instantiated for a risk closure), so it counts in the vendored-crates table, not as first-party risk credit.
- Target: Linux x86-64 hl-node 115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim status: observation (byte comparison of two complete FDEs); the source names and the
  closure shape are inferences, see below.
- Windows: complete .eh_frame FDEs 0x3914de0..0x3914f8f (431 B) and 0x3ebe180..0x3ebe3ea (618 B), both
  newly registered in research/byte-windows/fp-risk.json (register.py refuses overlaps).
- Scope: these two functions only. The callers 0x3d9e0b0 (729 B, Vec par_extend), 0x3c6dc40 (389 B) and
  0x44dcd90 (481 B) are not claimed (see "Not matched").
- Crate: [src/node115-risk-rank-scan](../../../src/node115-risk-rank-scan/) (MIT), rustc 1.95.0,
  indexmap 2.7.1 (rayon feature), rayon 1.10.0, rayon-core 1.12.1, tikv-jemallocator 0.6.0, ThinLTO,
  14 codegen units for the recon crate and 256 for every dependency (`[profile.release.package."*"]`),
  -C save-temps, v0 mangling; the vendored patch table and Cargo.lock of
  [src/node115-risk-rank-collect](../../../src/node115-risk-rank-collect/). The rank function and its
  account, map and meta modules are the committed sources of
  [RE-007-node115-position-rank](../RE-007-node115-position-rank/README.md), included unchanged by path.

This closes the item the [rank-collect packet](../RE-007-node115-risk-rank-collect/README.md) left
open: "0x3914de0 (second rank caller) is NOT matched".

## Result

| Window | Function | Bytes | Raw-equal | Relocation fields | Non-relocation differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x3914de0 | rayon IterProducer<Bucket<User, Account>>::fold_with(MapFolder<FilterMapFolder<ListVecFolder<(User, (f64, User))>, F>, Bucket::refs>) | 431 | 416 | 4 (16 B; one masked byte is also raw-equal) | 0 |
| 0x3ebe180 | rayon bridge_producer_consumer::helper<IterProducer<Bucket<User, Account>>, MapConsumer<FilterMapConsumer<ListVecConsumer, F>, Bucket::refs>> | 618 | 582 | 9 (36 B) | 0 |
| total | | 1049 | 998 | 13 | 0 |

Both relocation-qualified, not raw-equal. Every masked field resolves to a plausible target
(verify.py --report, offline.log):

- 0x3914de0: the position rank 0x446b840 (registered risk window), RawVec<(User, (f64, User))>::grow_one
  through GOT 0x64e8cb0, _rjem_sdallocx through GOT 0x64df4a0, _Unwind_Resume 0x63f0a50.
- 0x3ebe180: 0x3914de0 (this packet), ListVecFolder<(User, (f64, User))>::complete 0x35c3520 (registered
  foundation window node115-i3929-dw3-35c3520, not credited here), the rayon-core WORKER_THREAD_STATE
  accessor 0x5bbd780, global_registry through GOT 0x64e4e70, in_worker 0x3b92220 (registered foundation
  window), _rjem_sdallocx, panic_fmt through GOT 0x64df6b8, and two data fields: the string at 0x7a160f
  begins "mid > len" and the Location at 0x646f030 decodes to z_vendor/rayon/src/slice/mod.rs:843:40,
  which is IterProducer::split_at (self.slice.split_at(index)) in rayon 1.10.0. The rebuild compiles the
  same vendored file (offline.log shows the line). The names of the rebuild's anonymous data symbols were
  not compared.

verify.py checks each window is the complete FDE, recomputes the comparison, requires every masked
symbol to select one address, and rejects a flipped non-relocation byte, a one-byte-shifted target
window and the unmasked compare for each window (6 controls) plus the 5 expected call targets
listed in EXPECTED_TARGETS (11 controls in all). tests/test_risk_rank_scan_115.py adds a flip of the last unmasked byte.
verify.py --rebuild reproduces bodies.bin and records.json (offline.log).

## Observations (binary)

- callers.py (from the rank-collect packet): 0x446b840 has exactly two rel32 callers, 0x3913f74 (in the
  registered fold 0x3913ec0) and 0x3914ebf (in 0x3914de0). 0x3914de0 has one caller, 0x3ebe1f9 in
  0x3ebe180. 0x3ebe180 has 5 rel32 callers: rayon join closures 0x35c5f60, 0x35cbf40, 0x3718a90,
  0x3b89ce0 (all registered foundation) and 0x3d9e0b0 (unregistered). 0x35c3520 has one caller, in 0x3ebe180.
- 0x3914de0 takes the slice (pointer, length) in rsi/rdx and the folder by pointer in rcx: Vec
  (cap, ptr, len) then two words. It walks 0x98-byte buckets (account at +0, the 20-byte user key at
  +0x80), copies the user to rsp+0x50 and stores the bucket pointer at rsp+0x68, then calls 0x446b840
  with (out, asset, side, oracle, meta, &user copy, account). It reads asset, side, oracle and meta
  through two references: the folder word at +0x18 points to the filter closure, whose first word
  points to a struct of (&asset, &side, oracle, meta). On Some (tag dword 1) it pushes a 0x38-byte row:
  the user re-read from bucket +0x80 at +0, the 32-byte rank payload at +0x18.
- 0x3ebe180 keeps fold_with out of line and inlines MapFolder::complete and FilterMapFolder::complete,
  but not ListVecFolder::complete; the LinkedList reduce is inlined.
- Up the call chain (not compared): 0x3d9e0b0 is called only by 0x3c6dc40, which collects into a Vec of
  0x38-byte rows, sorts it (insertion sort below 21 rows, else through GOT 0x64e9460), and builds a
  map from it; 0x3c6dc40 is called only by 0x44dcd90. 0x44dcd90 tests the byte at +0xe0 of the state:
  if set it runs this scan over every account (0x3c6dc40), otherwise it collects the keys of a BTreeMap
  (0x3dbd970) into a Vec and runs the registered listed-user path (0x457c740 -> 0x3ebd810 -> 0x3913ec0).

## Inferences and unknowns

- The user/account pair on the stack: in the target the pair (User at +0, &Account at +0x18) is fully
  stored although rank only receives a pointer to the user. A pointer into one local holding the whole
  pair forces that store. Source form C (the committed one: `let entry = (*user, account);
  score(&entry.0, entry.1)`) reproduces it. In this crate (experiments.py, offline.log) forms A (score
  takes the pair by value), B (pattern-destructured pair) and D (score takes &pair) give 425, 420 and
  425 B at 12 and 14 units, while C gives 431 B at 12, 13 and 14 units. During exploration, in a scratch
  copy whose rows crate also held the (f64, User) push instance, A and D did give 431 B at 12 units, so
  the exact source form is not established uniquely; C is the only tested form that reproduces both
  windows in one build.
- The codegen-unit count is a proxy for #115's partitioning. At 12 and 13 units fold_with matches and
  the helper is 586 B (MapFolder::complete out of line); at 256 units fold_with is 125 B and calls a
  separate consume_iter, and the helper is 787 B (offline.log); at 15 units the helper matches and fold_with is 425 B. During exploration (scratch copy,
  form A at 2-20, 24 and 32 units) the helper had the target size only at 14 and 15 units.
- Names (ranked_all, score, User, Account) are inferred. The meaning of the flag at +0xe0 in 0x44dcd90
  and of the map built by 0x3c6dc40 is not established.
- The grow_one GOT call needs an upstream instance; the rows crate provides it, as in rank-collect.

## Not matched

- 0x3d9e0b0 (Vec<(User, (f64, User))>::par_extend, 729 B): this build gives 713 B. 0x3c6dc40 and 0x44dcd90
  are not reconstructed. None of them is registered by this packet.

## Reproduce

```sh
python3 research/work-items/RE-007-node115-risk-rank-scan/verify.py --report
python3 research/work-items/RE-007-node115-risk-rank-scan/verify.py --rebuild   (needs rustc 1.95.0)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=12 python3 research/work-items/RE-007-node115-risk-rank-scan/verify.py --rebuild   (negative: differs)
python3 research/work-items/RE-007-node115-risk-rank-scan/experiments.py C 12,13,14,15,256
python3 research/work-items/RE-007-node115-risk-rank-scan/experiments.py A,B,D 12,14
python3 research/work-items/RE-007-node115-risk-rank-collect/callers.py 0x3914de0 0x3ebe180 0x35c3520 0x3d9e0b0 0x3c6dc40 0x44dcd90
python3 -m pytest -q tests/test_risk_rank_scan_115.py
```

callers.py reads work/index/node-115-fde.tsv (`python3 tools/fde_extents.py --release 115 --output-dir work/index`).
Nothing here runs the captured node.
