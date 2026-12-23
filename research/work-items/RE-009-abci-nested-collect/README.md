# RE-009 #3923 · What the two nested row collectors pass to Rayon

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [group comparisons](../RE-009-node115-abci-group-identity/linked.json)
rejected both collectors at 445 versus 446 bytes. Does the different code
change the number of rows passed to the producer?

## Static observations

Each row below starts with an actual call instruction. The intervals are
half-open .text FDEs. [comparison.json](comparison.json) records the exact
calls through the two [worker chains](../RE-009-abci-nested-job/README.md).

| Group call | Collector | Producer | Next worker | Check |
| --- | --- | --- | --- | --- |
| 0x5618914 | 0x564bc00..0x564bdbe | 0x5b5c380 | 0x57c3bc0 | 0x5921e20 |
| 0x5618a14 | 0x564b740..0x564b8fe | 0x5b5c2d0 | 0x57c3a60 | 0x5921480 |

On the path reaching the call, the target computes the destination as the
vector pointer plus 144 times the old length. Insufficient spare capacity
branches to +0xf5, passing alignment 16 and stride 144 to 0x5963a10.
The checked subtraction and capacity comparison also guard the retry.
After the call at +0xc8, +0xda compares the count at rsp+0xa0 with the
request. A mismatch branches to +0x148. Only success stores old length
plus request at [r14+0x10] at +0xe2.

## Reconstructed argument layout

The descriptor in rbx supplies six qwords. The names follow the owned rows
and borrowed actions in [rows.rs](../RE-009-abci-nested-job/rows.rs).
The verifier traces each load, store and pointer calculation with arbitrary
qwords, assuming stable input disjoint from aligned stack scratch space.
At the producer call rdi points to rsp+0x90, rsi to +0x70 and rdx to +0x10.

| rsp offsets, inclusive | Qwords in order |
| --- | --- |
| +0x10..+0x20 | actions pointer, actions length, pointer to the context slot at +0x68 |
| +0x28..+0x38 | output destination, request, unsigned minimum of the two input lengths |
| +0x40..+0x68 | rows capacity, rows pointer, rows length, actions pointer, actions length, context |
| +0x70..+0x80 | rows capacity, rows pointer, rows length |

At +0x73 the node compares rows with actions and `cmovae` replaces rows
with actions on unsigned above or equal. At +0x7d the fresh build compares
the same operands and `cmovb` replaces actions with rows on unsigned below.
Both cases give the minimum. The original row length remains in the owned
vector. The producer reads and clears [rsi+0x10], then passes the callback
block in rsi. The next worker reads [rsi+0x28], the minimum at +0x38.
These observations distinguish the request, original length and zip limit
even though the modeled caller checks equal lengths before collection.

## Comparison boundaries

* The schedule spans [0x4f,0xb5) in Rust and [0x4f,0xb6) in the node.
  Both the archived and current Rust builds give the same 15 words and
  three arguments. Scratch registers and access order can differ.
* Outside that block the four changed local branch displacements cross it.
  All nine local edges must agree under the one-byte PC shift. Six direct,
  five GOT and five data fields are bound separately at their shifted PCs.
  Diagnostic data compares literal bytes or Rayon source suffix, line and
  column. No other text differences are allowed outside the block.
* The CFA advance changes from 222 to 223. All six LSDA regions and
  landing offsets map across the shift. Cleanup and reserve comparisons
  are recorded separately. This build still gives 346 vs 171 bytes for
  the producer and 119 vs 163 for the written-row drop.
* Both collectors remain byte mismatches. This proves a call boundary,
  leaving the full helpers, callback behavior and whole ELF unresolved.
  No registration, coverage or acceptance gate changes.

## Offline replay

Run at the repository root with the #115 artifact and vendored dependencies.
The verifier builds the live CheckedAction model plus rows.rs twice with
Rust 1.95.0, edition 2024, opt-level 3, overflow checks, 8 codegen units,
PIE and ThinLTO. It compares the saved output without executing node code.
Tests include corruptions to signedness, operand choice, stack slots,
reserve stride, the commit, worker selection and every external field.

```sh
p=research/work-items/RE-009-abci-nested-collect
mkdir -p work
python3 -B "$p/verify.py"
python3 -B tools/run_tests.py --only tests/test_abci_nested_collect_115.py
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-abci/Cargo.toml --test prepare_action_group
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
