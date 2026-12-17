# RE-006 i3915 — wide TWAP detail before start

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 4935d96a95364067bd5aff49c45f65bff5c63fb6. Before this
change only the 696-byte event had a tracker-level detail projection.

## Reproduce from the root

```bash
d=research/work-items/RE-006-node115-twap-advance-source/wide-detail
bash "$d/run.sh" work/i3915-wide
diff -u "$d/wide.log" work/i3915-wide/wide.log
sha256sum --quiet -c "$d/MANIFEST.sha256"
```

## Evidence

Change types: non-ui

Test results: checks.log records tool versions, input digests, offline tracker
tests in both profiles, formatting, Clippy, orderbook tests and replay of the
narrow comparison before refreshing its live detail.rs hash. The original
d0f08c2710496d93af1632b93a729eb0d819cee4f0000c4d0213e14bcf320ca2
input remains in the base commit. Shared catalogue drift in catalogue.log.

Proof of change: start-local/wide.log call at ELF VA 0x5a10c62 passes the
104-byte order to 0x5182640 before append and enqueue. The 712-byte event
contains a 120-byte detail. The full writer FDE ends at 0x5182b58. Its
peer 0x2a81550..0x2a81a68 has 1152/1304 raw equal bytes. All 38 differences
are four-byte PC-relative operands. compare checks each destination including
the unwind call. Three references select different addresses with identical
2048-byte tables. This compares two target bodies only. No Rust registration.

Runtime logs: wide.log and metrics.json record static replay, references as
[operand offset, writer destination, peer destination], 40 rejected mutations
and 8192 vectors. No captured execution. Compare binary64 bits against the
table and integer minute multiplier and cross-check against the RE-004
side_two_scalars and batch_asset_key projections compiled separately for tests.
The latter uses a synthetic batch tag only to reach its key calculation.

## Interpretation and gaps

The pair bounds check at 0x518265b precedes the two lookups through
0x64e5a60 → 0x3c087b0. Side zero wins a tie. Tags >=2 fall back to the pair.
The format record and four-byte character constants support @ and # prefixes.
0x51827f8 and 0x5182856 skip independent zero amounts. Nonzero price at
0x5182905 requires quote byte 73 minus base byte 72 without borrow. The
divisor at 0x458cd0 is 1e8. The shared append helper retains user and time
and starts the tracker only after success. Errors project divergent paths.
Valid unique maps only, excluding damaged buckets, allocation and unwind.
No full gate. Next compare an independent Rust ABI writer over this FDE.
