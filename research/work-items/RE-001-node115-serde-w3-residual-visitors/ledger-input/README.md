# RE-001 #3929 · Wave 3 AwsName visitor at 0x14be160

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The original test looked for an uncompared extent in a later ledger
that had already accounted for it. Rebuilding both ledgers from the
same ELF reproduces their TSV files byte for byte.

* The parent packet entered at `349e84afd1097498dde6e808487d766a42df2ce9`.
  Its input was the registry at `6c795740431fd2af1748431bfb2860a3ea14dc79`.
  [original.tsv](original.tsv) preserves that ledger's header and sole
  row for this start. No registered window overlapped the 1,223 bytes.
  The neighbour classification in the last column was an inference.
* The registry at `669b7cdf0b489006f006c642555d26233e546a32` already had
  one matching owner. Its 40-shard projection agrees with the saved one.
  The live owner still points at the same Wave 3 body and relocations.
  Changing the registered call target or the final jump-table entry
  fails the parent comparison.

The .text extent [0x14be160, 0x14be627) follows from FDE 0xcad6fc.
The raw match is 1,215 of 1,223 bytes. The parent compares outside
two four-byte displacements and checks the call to 0x14b3080 plus all
79 jump-table entries at 0x463f48. This is the same existing qualified
comparison. No new window, raw equality, symbol identity or milestone
is claimed. All parent hypotheses and rejections remain intact.

The test uses only checkout files and the pinned ELF. Replaying the
extraction separately requires the three historical Git objects above.
Run these offline from the repository root with assertions enabled.

```sh
p=research/work-items/RE-001-node115-serde-w3-residual-visitors/ledger-input
python3 -B "$p/replay.py" | diff -u "$p/replay.log" -
python3 -B -m unittest -v tests.test_serde_w3_residual_visitors_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Compiler-body and ledger replay](replay.log) · [Regression results](tests.log).
No harness rebuild or captured execution.
