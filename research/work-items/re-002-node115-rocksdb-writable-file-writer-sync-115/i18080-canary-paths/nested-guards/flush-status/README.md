# RE-001 #18080 — Does Flush already set the error byte before Sync?

Storage, RocksDB, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision `3c83ad2d35f6bc54e8b8af530ec3552a686201f0`.
Static observation with diagnostic interpretation. No captured execution.

## Reproduce

From root, Python 3.12.3 with assertions and Capstone 5.0.7 on Linux x86-64.

```bash
n=research/work-items/re-002-node115-rocksdb-writable-file-writer-sync-115/i18080-canary-paths/nested-guards
q=$n/flush-status
(cd "$n" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/flow.py" > /tmp/i18080-flow
cmp "$q/flow.log" /tmp/i18080-flow
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Earlier Sync comparisons supplied Flush's result. Here the parent guard replay
authenticates the target and checks the actual calls and guards. The new walk
propagates R15B zero/nonzero definitions to the sret byte on every ordinary
Flush return reachable with the same clear +0x89 byte as at Sync entry.
The log includes raw FDEs (VA equals file offset), unmasked body hashes and
selected text (VA minus 0x1000 gives file offset). Flush spans
[0x6051a20,0x605257c), Sync [0x6052800,0x60529ee).

Sync passes RSP as RDI at 0x605289b. Flush retains that pointer in R12 and
the writer in RBX. The code byte at 0x6051f69 therefore feeds 0x60528ab
after the inner equality check. There are five distinct triples of final
definition, writer store and status class. All three nonzero classes pass
one +0x89 store, respectively at 0x6051d14 (write), 0x60521c6 (file flush)
or 0x60524f9 (range sync). Names follow the sibling Flush packet. Both
zero classes bypass all three stores. This includes the explicit R15D
clear and a zero range result. No direct RBX-relative pending clear occurs.

## Comparison and limits

The outer failure branch repeats the store at 0x60529a0 before 0x6052883.
Thus even an inner guard failure after one of these stores has a prior
error write, though it cannot reach the outer guard. On ordinary Flush
error and outer mismatch the diagnostic needs seen_error and flush_called
true, sync_internal_called false. Entry seen_error was false. No status
returns from the failed check. Omitting each of three stores and flipping
each of four R15B tests separately breaks the relation in the analysis.

Other branches admit both edges. Loops converge by visited abstract state.
Assume ordinary returning helpers, ABI preservation, disjoint stack and
writer, no concurrent changes and no indirect overwrites. This does not
measure path frequency, prove callback behavior, compare Rust or change
the model. No masks, registry additions or gates. Next trace the other
callee's status byte to distinguish success from failure after both calls.
