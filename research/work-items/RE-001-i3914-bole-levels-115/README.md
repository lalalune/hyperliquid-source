# RE-001 #3914 · BOLE settlement levels and utilization

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF VAs. The question from the [six jump sites](../RE-001-i3914-bole-access-115/)
is which entries the settlement caller supplies and what consumes those values.
[Shared guards](../../../src/l1-shared/src/state_guards.rs) and
[Rust checks](../../../src/l1-shared/tests/bole_levels_115.rs) cover these decisions.

## Callers and observations

[verify.py](verify.py) checks 15 direct call sites across eight destinations
by scanning .text for E8/E9 references and decoding the containing FDEs.
There are no RELATIVE slots to these starts. Seven incoming ECX assignments
supply 0 or 1. The two wrappers at 0x2c65980 and 0x55e4ad0 have separate
spill and reload witnesses. This does not exclude indirect callers.

* From 0x2c622f0 the [settlement leg](../RE-004-i3908-bole-settle-leg-2c62590/)
  at 0x2c62590 loads the captured flag through environment +0x18.
  At 0x2c625ca it XORs the flag with 3 and at 0x2c625ce doubles it
  before XOR with 2. The 0x2762570 wrapper forwards the resulting pair
  to 0x2bb7270 (9,763 bytes), spilled at RSP+0x84 and +0x3c.
  The second value indexes 0x60920c in all six fragments. This accounts
  for entries 2 and 3 on the boolean path. No corresponding caller
  evidence here establishes entries 0 and 1.
* The 0x55ded30 parent calls 0x55defd0 (9,978 bytes) twice. Here the pair
  is at RSP+0x47 and +0x1f. The incoming chain through 0x55e4ad0 has
  literal 1 at 0x4da47ee. Zero on this path is a synthetic control.

| Flag | Utilization selector | Minimum level | Limit if enabled | Weight fragment | Sum offset |
| --- | --- | --- | --- | --- | --- |
| 0 | 2 | 3 | 90,000,000,000,000 | 0x2bb8eef | +24 |
| 1 | 0 | 2 | 95,000,000,000,000 | 0x2bb8ead | +32 |

Names Standard and Relaxed are inferred. The scale is 10^14. The target
selection at 0x2bb755a agrees with 0x2bb9280 and the inlined variant.
The unsigned branches at 0x2bb94d2 and 0x55e1062 allow equality.
The [account classification](../RE-001-node115-l1-bole-value/) compares
debt at +8 to sums at +40, +32 and +24. The first strict excess yields
level 0, 1 or 2 respectively, otherwise 3. The comparisons at 0x2bb90cf,
0x2bb9559, 0x55dff89 and 0x55e114c accept the minimum itself.

With a present reserve LTV, flag 0 takes the field at +8 unchanged.
Flag 1 uses 2x/(1+x) below one half and (1+x)/2 from one half,
truncating in scaled units. The last value below half gives
66,666,666,666,665 and half gives 75,000,000,000,000. Absence remains
distinct from zero. RDI before 0x2bb8f4a and 0x55dff07 is the selected
sum less debt, clamped to [0, 10^15] then multiplied by 100.

The [reserve updates](../RE-001-node115-l1-bole-update/) return tag 2
on error. For supplied successes the first word is saved at 0x2bb8b10
or 0x55e0c76. At 0x2bb94d8 and 0x55e106f borrow selects revaluation
for either tag. Withdrawal selects it for tag 1 only. The LTV
interpretation follows the reserve layout. Supply and repay bypass
this local check in [injected branch controls](gates.tsv).

## Method and limits

The repository interpreter runs the caller entries on synthetic enabled
state with a user supplied. For the second leg it supplies a zero first
result. Later fragments start from explicit successful summaries, reserve
records, update tags and ratios. The tail copy is skipped. The two wide
division calls use unsigned integer division after checking the relocation
destination. [66 rows](levels.tsv) compare both legs, both bodies, all
six separate dispatch sites and both health comparisons. Some extreme
and disordered inputs test the local operations only. Eight independent
in-memory instruction mutations change selectors or branch conditions.
See [offline results](offline.log). No captured executable ran.

These are local decisions. End-to-end reachability, conversion results,
map traversal, mutation, cleanup, compiled comparisons and operand
placement remain open. No masks, new window or gate credit.

## Reproduction

From the repository root with Python 3.14.10, Capstone 5.0.7 and Rust 1.95.0.

```sh
D=research/work-items/RE-001-i3914-bole-levels-115
python3 -B "$D/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/l1-shared/Cargo.toml --target-dir work/target
python3 tools/run_tests.py tests --only tests/test_l1_shared_bole_levels_115.py tests/test_l1_shared_bole_retries_115.py
(cd "$D" && sha256sum -c MANIFEST.sha256)
```
