# RE-012 #3927 | How do failed replica probes affect the startup maximum?

Component node-runtime. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8b5af1a10f38a969846550e8afdae9aeb8af7d9a. The affected paths
were unchanged at upstream 2ced71029594ecc13bd53f03013770e51880ceb7.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33, assertions enabled, run

```sh
p=research/work-items/RE-012-node115-startup-end-height-window/tree-sample
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only independently built Rust tests and the synthetic trace driver run.
The command retains temporary traces under ignored work/. No target execution.

## Evidence

Change types: non-ui
Test results: 13 tests passed in each offline locked profile. The refreshed
base passed make verify. As before, catalogue-check reported a stale
research/catalogue/byte-coverage.json before this change.
Proof of change: before.log records the missing API on the base with
`cargo test --offline --locked --manifest-path src/node115-bulk-path-tree/Cargo.toml --test sampling`.
The same cases now exercise 17 tree sizes times 32 masks, root failure,
and mixed failures including checks of error lifetime.
Runtime logs: offline.log records both builds, tool and input hashes,
selected instruction bytes, corruption checks and the common raw trace.
Each trace row gives tree size, success mask by attempt, visited indices
and the maximum or none.

## Implementation and comparison

The parent packet supplies the cursor and vector proof. replay.py decodes
three complete ELF VA ranges 0x595b1a0..0x595b512, 0x5accff0..0x5acd160,
0x543dab0..0x543dc44 from FDE starts and checks selected operands. The
replica-lookup replay checks the per-attempt handoff and reverse cursor.
The parent sets 5 at stack +0x98 relative to a +0x50 iterator. The materializer
compares +0x48 with +0x40 and calls 0x543dab0. At 0x543db5c the budget
decrements before 0x543db64 calls 0x595b520. The loop stores both result
words and drains via 0x51ded00. A zero tag seeds the parent maximum.
Three unsigned CMOVBE sites cover paired and tail updates.
Changing the budget to six, incrementing it, or using signed CMOVLE
fails the instruction checks.

New Rust in src/node115-bulk-path-tree/src/sample.rs consumes the tree,
calls replica_file per attempt, releases the prefix in forward order,
and keeps errors through the scan. This extends the owned bulk tree beyond
the existing filesystem reader's standard set traversal. No real listings
or child processes are needed. The independent Python calculation slices
descending synthetic indices by the decoded limit and uses unsigned maxima
over selected 64-bit fixtures. Both builds agree on 320/320 traces each.
An empty trace also failed the comparison during replay development.

## Results and limitations

Static observations support the logical model under valid tree and canonical
result premises. Synthetic labels are fixed-width and sorted. Metadata,
filename parsing and line count remain supplied boundaries. Native cleanup
layout, unwinding, compiled equality and linkage are unmeasured. No masks,
registration or gate requested. Next bind the selected filename and count
output to the measured height callback, including parse failure and overflow.
