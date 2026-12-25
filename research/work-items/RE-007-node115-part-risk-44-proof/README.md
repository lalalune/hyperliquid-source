# RE-007 #3916 | Three limit decisions before return from 0x44868f0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested parent `f7af0efa5b74dcab057d07570eaa72276c5af13e` plus the files
in this change. Static ELF inspection only. No target instructions ran.

## Question and scope

What happens when an optional asset limit, a size limit and a cached
notional fold compete? The catalogue has no row for the 3,239-byte
0x44868f0 caller. Its other fold caller 0x44883f0 has 71 raw differences
in 1,071 bytes. The superseding RE-007-node115-asset-notional-folds
registration has 27 raw differences in 616 bytes for 0x37c1480 and
matches outside its relocation fields. The shared search at 0x45547e0
is 289/289. The earlier local harness reported 675 bytes for the fold.
The current assigned source already converts the price only on a hit.

Added fold/src/rest_limits.rs and fold/tests/rest_limits.rs under
src/node115-risk-asset-ntl-fold. The integration test imports the new
unit by path to preserve the older packet's hashed lib.rs. It calls
asset_ntl_fold::total, whose checked map iterator uses the local
fold_l1map deque/tree implementation. The bin anchor is a code generation
harness. There are no external Cargo dependencies. This packet adds the
verifier, log, explanation and manifest. No registration or gate changes.

## Observed in the ELF

The log records actual PC-relative FDE extents and selected instructions.
The branch slice assumes rbp = i64::MIN and the saved word at rsp+68
from 4486a44..4486a65. Offsets below are hex. All four paths converge
on the store at 44874bc.

* 4487201 calls 45547e0. Deque miss or out-of-range index goes to
  4487272. On a hit 4487237 loads r14 from rsp+18, also loaded at
  4487187 on the tree path. At 4487241 signed multiplication by rbx
  and addition of rsp+20 each reject overflow with base+f. Only then
  is the pointed-to limit checked for a high bit and compared with
  signed jg. Equality falls through.
* 4487272 loads r14 from r11+478 and r12 from r11+480. Signed addition
  of rbx and r10 on overflow selects the wrapped sign mask XOR base.
  This gives MAX for positive overflow and MIN for negative overflow.
  The cold call passes edi=0 and the location at 648ba08 to the
  [overflow recorder](../RE-001-node115-overflow-event-identity/README.md).
  A negative sum bypasses the size comparison. Otherwise unsigned jbe
  admits equality. Excess selects base+10.
* 448744e constructs three words from rsp+18, r15 and rsi (rsp+20).
  The iterator starts at zero and ends at [r11+10]. At 4487492 rsi
  remains the fold seed. The fold calls 45547e0 at 37c1626. Its zero
  term merges at 37c14c0, product and sum failures clear eax, and
  success sets eax=1 with the accumulator in rdx.
* 448749f sends failure to base+11 before checking r14. On success
  a high-bit limit goes to 4487504, shared with the asset conversion.
  The nearby 43-byte unwrap literal and GOT relocation to 1680c30
  agree with [unwrap_failed](../RE-002-node115-std-assert-link/README.md).
  Signed jle at 44874ac restores the saved word (base+1b) via 44873b7.
  Excess returns base+11.

## Inference and limits

AssetLimit, SizeLimit, TotalLimit and Continue name these four outcomes.
The hook represents one overflow event. Global recorder state, the original
enum layout, prior lookup and caller entry conditions, economic units and
other paths are outside this slice. Inputs describe register values at
the slice, including extremes whose reachability from orders is unknown.
The test object uses a separate optimized Rust library compilation. Its
325-byte check and 878-byte try_fold are logged in full with ELF relocations.
The latter inlines search and differs in extent from the target. There is
no normalization, linked placement or byte identity claim. No new complete
window is ready for registration.

## Evidence

From repository root run

```sh
p=research/work-items/RE-007-node115-part-risk-44-proof
python3 "$p/verify.py" > work/r44-replay.log
cmp "$p/offline.log" work/r44-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier creates a temporary target directory under work, sets
R44_CASES to its generated table, and runs the following test with
rustc 1.95.0. Exact object compilation arguments are in verify.py.

```sh
cargo +1.95.0 test -q --release --locked --offline -j2 --manifest-path src/node115-risk-asset-ntl-fold/Cargo.toml --target-dir work/r44/build --test rest_limits
```

The standalone command runs the named boundary assertions. Replay also
checks 3,000 cases per map against a static arithmetic model using the
decoded jg, jbe and jle predicates. It fixes price at 3, seed at 2 and
one stored position equal to rbx. The hand-selected cases vary these
independently, including absent versus zero size, fallback mark, signed
overflow, invalid cap ordering and event count. The verifier rejects a
copy of the caller FDE header with its range shortened by one byte.
The log omits test timing. Compiler and disassembler versions are recorded.

make doctor passed. make verify authenticated the node and verified
imports, then failed on the unchanged packet digest for
../../../tools/node115_lu_bintableinit_caller_6sites.py before these edits.
Focused offline checks are independent of that failure. Full suite and
integration remain with the coordinator.
