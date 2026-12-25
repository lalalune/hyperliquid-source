# RE-007 #3916 | #115 group maintenance input to a ratio

Risk, nested-risk-054. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base 453fee8003bb824dc11103bd1b2238a721dc0236. Static analysis only. Non-UI change confined
to this packet. No production code, gate or membership changes.

## New caller binding

The [fold packet](../RE-007-node115-margin-folds/) lists 2c61bef as
an xref. The [wei pair packet](../RE-010-node115-wei-pair-closure-sum/)
studies the later callee. Here the new result is the selection, reduction,
scale and subsequent use of the mode-2 result in the enclosing 1975-byte
FDE [2c61b30,2c622e7). All addresses are hex ELF VAs. No overlapping
catalogue window found. Candidate for caller reconstruction only.

* At 2c61b4c the count at arg1+1340 controls iteration over arg1+1338
  with stride 510. Zero count bypasses multiplication with zero. The
  comparison at 2c61b97 skips groups whose +58 differs from arg3.
  For each match, 16+4 bytes from arg2 go to 4716be0 with group+60.
  RAX or the 64fda80 fallback supplies RSI. Group+148 goes in R9,
  group on the stack, output at rsp+30, EDX zero and ECX two.
* Through 64e6d20 the fold excludes nonzero stored tags before the
  summary call. Its saved CL reaches 3bebbaf through rsp+1c.
  The [summary](../RE-007-node115-position-summary/) uses index two,
  reaching 448b890. Its +38 selector and magnitude feed the resolver
  and maintenance helper. This identifies the child projection's
  MarginTableA for this caller. The incoming cap byte is immaterial.
  The stored tag is zero, so the helper result reaches summary+10,
  fold rsp+90, the unsigned RBP sum and fold output+8. The caller
  reads rsp+38, excluding the signed first word from this reduction.
* At 2c61bfd unsigned carry calls the shared reporter with EDI zero
  and qtys/mod.rs line 833, then clamps to u64::MAX and continues.
  After the loop MUL by 100 tests the high half. Above
  184467440737095516 it returns EAX zero and XMM0 zero. Otherwise
  2c61cb9 stores the scaled word S at rsp+18. This distinction
  excludes saturating multiplication and scaling individual rows.
* Conditional on reaching 2c62156, take A, B, C, D as R12, R14,
  RDX and RBP there. On paths without addition carries the numerator
  is A+S+B. A zero numerator returns EAX one and XMM0 zero. Otherwise
  the denominator is A+S+C plus D only if A is zero. SETNE records
  denominator nonzero and DIVSD still follows. Unpacking each u64
  into low and high halves with biases 2^52 and 2^84 then subtracting
  them yields the low half and high half times 2^32 before ADDSD.
  Four report sites independently resolve to impl_wei.rs line 6.
  These support a quantity interpretation. Economic names and units
  for the ratio remain unknown.

## Scope and replay

The dependency-free child src/node115-margin-range/position-modes is
a standalone projection. The parent's manifest has no child dependency.
Its dispatch test checks the enum mapping. No production linkage or
new compiled excerpt is claimed. Existing unlinked peer hex compared
without normalization differs at 48/994 and 33/359 bytes respectively.
See offline.log for offsets, FDE hashes, resolved RELATIVE edges and
controls. The outer FDE has no reconstructed byte denominator here.

verify.py reads actual frame records and decodes three entire bodies.
flow.txt selects operands. Direct branch checks and seven dominance
tests use normal intraprocedural edges, ending at returns or FDE ends.
An initial walk crossed the final fold bounds call at 3bebd5c and
failed at 3bebd62. The walk now stops at that boundary. Assumptions
include valid container lengths, ABI preservation, returning reports,
and no indirect overwrite of the saved scale by helpers. Direct stack
writes are checked. Lookup internals, intervening branches, ratio
carry semantics and exceptional exits remain outside the claim.
Five arithmetic model cases check boundaries independently of target
execution. Negative controls swap actual signed table entries and
substitute the sibling backstop relocation in memory.

From root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
GNU readelf 2.42 and rustc 1.95.0, run

```sh
p=research/work-items/RE-007-node115-nested-risk-054-proof
python3 "$p/verify.py" >work/054run
cmp work/054run "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline -j2 --manifest-path src/node115-margin-range/position-modes/Cargo.toml --target-dir work/054cargo
make doctor
make verify
```

Initial make verify at 9db3ecb8ae failed on the existing
src/exchange/src/perp_trade_limits.rs packet digest. Both make checks
passed on refresh at 91fcc29cc4. No shared files repaired here.
