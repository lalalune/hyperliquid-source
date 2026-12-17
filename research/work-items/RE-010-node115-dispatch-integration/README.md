# RE-010 dispatch and handler integration

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This packet asks which central handler paths have independently checked
behavior and how many functions in the existing dispatch audit have an
equal-size compiled comparison. The integration applies the RE-010 and
required RE-005 work from the checkout based on `043140db1` to
`f6f3730ba738c4c0ca8fa673972b2fe7f69c53de`. The implementation lives in
`src/action-dispatch`, `src/action-wire` and the handler dependencies in
their Cargo manifests. The public recovery context, spot and staking
state, and price calculation are dependencies of those handlers.

## Binary observations and interpretation

[Instruction records](pins.log) bind all three central calls and their
direct-router counterparts. The verifier checks 84 instruction sites in
19 containing FDEs, callee entries, RIP-relative constants and relocated
slots. It rejects substitutions of an owner check, rounding target,
precision and separator. Addresses below are virtual addresses in the
authenticated file. All offsets in the Rust action views include the tag.

- Arm 51 reaches 0x23989e0. The byte length at +0x18 must be below 101.
  At 0x44c83f0 an empty value returns 0x146. The 11-byte separator at
  0x7d2e90 is `subaccount:`. The iterator at 0x3da8440 counts down from
  two and emits the remainder on the last iteration. Only the prefix
  before a separator passes through the reverse whitespace scan at
  0x44e55a0. The suffix goes to the address decoder before the decimal
  parser. Mode 2 with six digits at 0x44c8544 uses the existing half-even
  USDC scaler. A supplied child always goes through 0x2c00d20.
- Arm 59 reaches 0x239d920. It rejects the unsigned amount starting at
  0x0ccccccccccccccc with code 0x154 and preserves the offending word.
  The two paths read the account category at +0x3c and apply exchange
  flags +0x7b8 and +0x7b9. The shared function at 0x2c037a0 checks
  +0x42ac, then passes DEX 0, the selected key, the inverted direction
  byte and the amount to 0x2a82ea0. This is the Rust continuation boundary.
- [The transfer interpreter](transfers.py) supplies the decoded result
  of 0x44c83f0 and the category returned at 0x2a8a770. It follows the
  original wrapper, empty and single-row owner paths and transfer gate,
  stopping at the balance call. [The 1,008 rows](transfers.tsv) contain
  input kind, class, flags, error word or zero, key, amount and direction.
  There are 160 handoffs, 448 owner failures, 160 disabled sends, 112
  overflows and 128 category failures. Four operand changes were detected
  in [the replay](transfers.log). The Rust test uses real action headers
  and decimal strings. Native decimal parsing and downstream balance
  writes are outside this interpreter comparison.
- Arm 80 reaches 0x285d2e0. The clock path at 0x14c2c50 consumes a period
  length and index. Elapsed seconds and subsecond remainder are converted
  separately, scaled by 1,000 and rounded at 0x63efe40. See the
  [1,366 bid cases](../RE-010-node115-gossip-priority-handler/README.md)
  for cap and balance payloads, reservations, fees and slot writes.
  [Arm 85](../RE-010-node115-disable-trader/README.md) adds a linked
  trader to the restriction set checked on the next dispatch.
- The [admission evidence](../RE-010-node115-dispatch-admission/README.md)
  traces the override edge at 0x2c05cb1 through 0x2c05d84. The node test
  previously expected a restricted original key to dispatch when an
  override existed. It now checks both keys and an unused-alias control.

## Comparison scope and remaining work

[The closure check](closure.log) enumerates 105 FDEs and 138,081 bytes.
[The registry audit](audit.log) joins exact half-open address intervals
and keeps unregistered and unequal extents visible.

| Group | Audited | Equal after recorded relocations | Raw-equal |
| --- | ---: | ---: | ---: |
| Routers and selectors | 5 | 1 | 0 |
| Central handler entries | 92 | 77 | 0 |
| Shared helpers | 5 | 2 | 0 |
| Router callers | 3 | 0 | 0 |
| Total | 105 | 80 | 0 |

The 80 qualified windows cover 98,694 bytes and include one Rust standard
library and one vendored dependency window. Five extents differ in length
and 20 intervals lack a registered comparison. The separate 156 selected
first-party dispatch windows in the generated catalogue include functions
outside these 105. The 145 added dispatch and wire records include 114
aligned first-party windows, 25 aligned dependencies and six unequal
extents. No ratio here estimates total node or handler coverage.

The [switch comparison](switch.log) preserves the short direct and timed
builds. The [alternate builds](inner.log) have equal extents but still
differ in two unmasked branch bytes each. No local branch bytes were
masked to obtain a match. Whole-handler identity, remaining delegated
effects, linked call and data addresses, native ABI and whole-ELF
equivalence remain open. The identity gate stays false.

## Reproduction

Run at the repository root. The older bid consumer pins two historical
parser files. Its guard rejected the current parsers. The commands below
replay the unchanged packet using exactly its pinned sources in ignored
storage. [The replay](bid-replay.log) binds 4,020 instructions in 16
bodies. SHA-256 checks cover the offline Cargo sources in the consensus
and node vendor directories, with licenses preserved in the source trees.

```sh
d=research/work-items/RE-010-node115-dispatch-integration
sha256sum -c "$d/vendor.sha256"
python3 -B "$d/verify.py"
python3 -B "$d/transfers.py"
python3 -B research/work-items/RE-010-node115-action-dispatch-closure/verify.py --self-test
python3 -B "$d/audit.py"
python3 -B research/work-items/RE-010-node115-dispatch-switches/verify.py
python3 -B research/work-items/RE-010-node115-inner-dispatch/verify.py
python3 -B research/work-items/RE-010-node115-gossip-priority-handler/verify.py
python3 -B research/work-items/RE-010-node115-disable-trader/verify.py
p=research/work-items/RE-010-node115-priority-bid-consumer
r=work/dispatch/replay
mkdir -p "$r/research/work-items" "$r/tools"
cp -r "$p" "$r/research/work-items/"
git show 8fd8db680:tools/elf_index.py >"$r/tools/elf_index.py"
git show 8fd8db680:tools/fde_extents.py >"$r/tools/fde_extents.py"
python3 -B "$r/$p/verify.py" --target artifacts/node/115/hl-node --capstone
```

The new comparisons brought the already compact registry to 104,958,313
bytes, above the 104,857,600-byte GitHub limit. A repeated boundary
description was shortened without changing any source, hash, interval,
operand mask or prior candidate outcome. [The size log](registry-size.log)
records both strings and the digest after reversing that substitution.
The new file is 104,810,949 bytes. No tooling change was required.

## Evidence

Change types: non-ui

Test results: Implementation `9d4ba753a3dc444ee74694276a59606eb6cc1949`
and transfer fixture revision `953d4d1fbe0ee4c024396282b23116f234c08d65`,
Linux x86-64, Rust 1.95.0, Python 3.14.10 and Capstone 5.0.7.
[Offline Cargo commands and results](rust.log) include 227 dispatch
tests each in debug and release, Clippy with warnings denied for the
dispatch crate, 66 wire tests, 32 node tests and eight exchange tests.
Build dependencies emitted warnings. The date-time display crate built
with zero standalone tests.

Proof of change: [The node regression](rust.log) retains the failing
override expectation and corrected outcome. [The action tests](checks.log)
include all 44 action test files, 375 tests, and a separate run of 30
catalogue, byte census and ABCI closure tests. See also the
[override layouts](../RE-010-node115-override-lookups/README.md) and
[signer entries](../RE-010-node115-action-signer-entry/README.md).

Runtime logs: [Static and offline checks](checks.log) include make reproduce,
verify and catalogue-check. The initial repository-wide run reported a
stale parser pin during integration and a missing generated FDE index.
After preserving the current parser pin and running `make index fde-index`,
verification and the ABCI closure test passed separately. The full
1,834-file run was still in progress at capture. No whole-suite pass,
hosted CI, captured executable run or live chain behavior is claimed.
