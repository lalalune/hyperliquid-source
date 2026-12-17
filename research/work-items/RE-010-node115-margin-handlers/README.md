# RE-010 · Isolated margin and leverage handlers

Component `action-dispatch`. Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. The unit of comparison is a complete FDE reached
by an actual call from the [switches](../RE-010-node115-dispatch-switches/arms.tsv).

| Index | Central | Direct | Timed | Direct exchange | Timed exchange |
|---|---|---|---|---|---|
| 37 | 0x2c13e70 | 0x25c0200 | 0x514dac0 | 0x2c2d6f0 | 0x556b3a0 |
| 38 | 0x2c09400 | 0x285e890 | 0x51533e0 | 0x2c2f930 | 0x556fdf0 |
| 39 | 0x2c11af0 | 0x25bfd90 | 0x514bb70 | 0x2c2cf50 | 0x556ab20 |

## Observations

The [central handlers](../RE-010-node115-fallible-handlers/README.md)
select one asset, call 0x2c202b0 and 0x2c206b0 and delegate to the
direct entry with the original caller. The second check receives zero.
Index 38 passes a local copy of the caller. Offsets below include the
eight-byte action tag.

Each inner body calls 0x46aac00 through slot 0x64e5b38 with the asset,
exchange +0x7c0 and exchange +0x90. A successful decode has tag 0x1a2.
Market discriminant 1 produces outer tag 15, error 0x174 at +0x10 and
the internal spot index at +0x18. A resolver error is forwarded instead.
No local send-enable check occurs. Subsequent exchange calls receive a
20-byte copy of the user, the internal perpetual index in rcx and the
individual arguments below. Exchange success maps to byte 14 and failure
to byte 15 with its 112-byte error at +0x10.

- **37** reads asset +0x10 and signed ntli +8. The negation and conditional
  move at 0x25c02c1 yield the unsigned magnitude, including 2^63 for the
  most negative input. Magnitudes from 0x0ccc_cccc_cccc_cccc inclusive
  produce 0x154 and the magnitude. The call at 0x25c02fe uses the original
  signed amount in r8. The isBuy field contributes no argument.
- **38** reads asset +0x20. At 0x285e957 a length of at least 101 at
  +0x18 produces 0x158 and the address of the header at +8. The public
  safe view reports that code and keeps the header at its known offset.
  Shorter strings enter 0x43099f0, including the fallback and 0xb0
  paths. The 16 bytes at successful return +4 go to 0x5c44b40. A failed
  conversion gives 0xaf. Success drops the unused error at 0x42320d0 and
  restores the binary64 input in xmm0 before 0x285e9fa. The wrapper
  imposes no sign or leverage range constraint.
- **39** reads leverage +8 as a dword, asset +0xc and isCross +0x10.
  At 0x25bfe7e r8d carries the zero-extended flag and r9d the full
  leverage. The Boolean interpretation assumes a decoded action.

## Reconstruction and comparison limits

`src/action-dispatch/src/selection.rs` now exposes typed arguments for
these three exchange calls and the spot index on rejection. Top-up uses
the existing decimal conversion and retains the resulting bits for
equality. The caller supplies detached text. Bad UTF-8 and invalid
referents are safe-view failures. The field names follow the existing
action wire types. Downstream balance changes, leverage decisions and
full parser equivalence remain open.

The independent Rust comparison uses opaque callees in `main.rs` and
`resolver.rs`. Alternative result variants constrain size, alignment,
niches and drop glue only. The verifier checks each symbol, instruction
kind, addend of −4 and linked address or relocated slot. Each of the
four complete 37/39 FDEs agrees outside its two call fields. Of 1,346
bytes, 1,318 agree raw and all 1,314 outside the eight relocations agree.

Both 38 builds occupy 669 bytes versus 668 in the target. Stack slots
and result-tag stores differ. All five calls are bound separately,
including the two crate-local drop symbols. Neither body receives credit.
The two native copies agree across the complete instruction streams
after checking the distinct destinations. The concrete interpreter
exercises every instruction of each copy with ten cases. Its hooks
control market, parse, conversion, drop and exchange outcomes. The
conversion hook uses a synthetic binary64 value and the drop hook
clobbers xmm0. This checks the spill, reload and argument copies
independently of decimal arithmetic. No other operand masks, helper
identity, data identity or whole-node equivalence are claimed.

## Evidence

Change types: non-ui

Test results: On Linux x86-64 based on `043140db1f03cf49f10d462436a5f385ad28abb3`,
two offline builds of both comparison roots per index, five Python tests,
137 dispatch release tests, Clippy and 57 exchange tests passed.
The dependency build emitted existing warnings. Separate repository
suites have unrelated failures. No captured executable ran.

Proof of change: [571 checked sites](sites.tsv), [raw Rust bodies](rebuilt.hex),
[operand and trace records](records.json) and six cases in
`src/action-dispatch/tests/margin_handlers.rs`. Negative controls include
each linked operand, a wrong exchange symbol, the magnitude bound,
spot and length codes, decimal copying and the dropped fallback error.

Runtime logs: [Offline comparisons and tests](validation.txt). The first
symbol test incorrectly required compiler-generated local drop symbols
to have the same crate hash. The revised check requires both local
symbols to identify the same dropped type and resolve to 0x42320d0.

```sh
p=research/work-items/RE-010-node115-margin-handlers
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_margin_handlers_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/exchange/Cargo.toml --tests
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
