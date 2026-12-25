# RE-007 #3916 · outcome split plan at 0x3c025e0 (unmatched same-extent candidate)

Component risk, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One previously unregistered FDE [0x3c025e0, 0x3c027d2), 498 bytes. The rebuilt
function has the same length but is **not byte identical**: two bytes outside
relocation fields differ (see Comparison).

## Replay

Run from the repository root with Rust 1.95.0, Python 3.12 and pyelftools 0.33.
The node is static input and is never executed.

```sh
p=research/work-items/RE-007-i3916-outcome-split-plan
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_outcome_split_plan_115.py
```

The first export added `--write`. The verifier builds [src/main.rs](src/main.rs)
twice in separate empty Cargo homes and target directories (lockfile, ThinLTO,
opt-level 3, overflow checks, 16 codegen units, jemalloc, CARGO_INCREMENTAL=0,
indexmap 2.10.0 with its source path remapped to the
`/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap` path that #115 records),
takes `<osplit::State>::split_plan` from the object files and compares it with
the node bytes. [offline.log](offline.log) is the raw output of that run,
including both bodies in hex, the negative controls and the objdump lines of
the differing compare.

## Evidence (observed)

- The FDE [0x3c025e0, 0x3c027d2) is reached only through GOT slot 0x64e7b88,
  from 12 indirect calls in the FDEs that start at 0x2c39080, 0x558d4c0 and
  0x5592650 (listed in verify.py; each call and slot is checked).
- All 10 relocation fields resolve to the expected destinations: direct calls to
  IndexMap::hash::<u64> (0x47172c0) and IndexMapCore::get_index_of::<u64>
  (0x3ed2280); GOT slots of _rjem_malloc (2), handle_alloc_error (2),
  panic_bounds_check and _rjem_sdallocx; the PLT stub of _Unwind_Resume; and the
  core::panic::Location 0x6493b30 = indexmap src/map.rs:762, whose file, line and
  column the verifier checks.
- Ten corruptions (opcode, target bytes, truncation, unplaced body, missing
  relocation, other callee, other GOT symbol, other Location line and file) are
  rejected.

## Inferred role

Same Plan/Leg types as the matched outcome leg plan builder
([RE-007-i3916-outcome-leg-plan](../RE-007-i3916-outcome-leg-plan/), 0x3c02d40):
look up the outcome of the input leg in the IndexMap<u64, Outcome> of the state
(Err code 4 when it is missing), units = total / 1000, Ok(None) when that is 0,
otherwise a plan with the input leg as the single leg and two per-item legs
(outcome, token 0 / token 1, units), mode 0. The type and field names are
inferred, not recovered.

## Comparison and limits

458/498 bytes raw equal; 456 of the 458 bytes outside the 10 four-byte
relocation fields are equal. The two differing bytes are the immediate at +0xbc
and the jcc opcode at +0xc0: #115 has `cmp r13, 0x3e7; ja`, this build has
`cmp r13, 0x3e8; jae`. The branch, its targets and the block order are the
same. Source forms tried earlier without changing that compare (units == 0,
!= 0, > 0, >= 1, total < 1000, <= 999, match, NonZero, then()) are not part of
this evidence. The window is registered with the label words `unmatched
same-extent candidate`; it is not a byte match.
