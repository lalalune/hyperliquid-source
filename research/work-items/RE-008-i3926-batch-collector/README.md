# In-place block batch collector on node #115

RE-008 #3926. Pinned Linux x86-64 node
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
read only as data. This packet uses synthetic rows. No peer traffic,
signing or live admission checks.

**Open comparison.** Rust emits a 1,996-byte Vec IntoIter::try_fold.
The target spans 2,060 bytes at 0x2705af0..0x27062fc. The range, frame
instructions and exception table differ. Neither body is shortened
or padded. The registry gives no aligned byte credit.

## Reading the batch

The state method calls the [in-place driver](../RE-008-round-floor-115/README.md)
at 0x2e0a56e. Its call at 0x231b71c reaches this loop. The Rust probe
uses the concrete [peer conversion types](../RE-008-i3926-peer-conversion/types.rs).
The input and output elements both occupy 432 bytes. The input puts a
signed block first and the transaction vector at +376. The output puts
the vector first and the optional block at +24. Both retain the 32-byte
identifier at +400.

The model consumes the vector with filter_map. An identifier already
present in the state map at +520 keeps its transaction rows without the
block. For a miss, the selected round plus one, saturating, must reach
the floor at +712. The code tests membership again before the opaque
admission callback. Only a successful callback retains the block.
The second search cannot produce a different answer on a stable sorted
map, yet it matters for the code comparison. Removing it produces a
1,206-byte symbol with a single ring search in this build.

[verify.py](verify.py) groups all 32 compiler fields and 32 observed
node operands by role. These groups describe helper usage, not aligned
positions. For example the two direct searches have fields at +510 and
+1274 in Rust versus +508 and +1267 in the node. The caller check and
destination checks are independent of the fixture comparison.

Three helpers in the same object reproduce complete, already registered
node functions after target-assisted placement, with equal parsed unwind
records. They receive no duplicate registration.

| Helper | Start | Bytes |
| --- | --- | ---: |
| Drop transaction rows | 0x2776e90 | 256 |
| Drop signed block | 0x2778410 | 44 |
| Drop initialized output on unwind | 0x27755c0 | 119 |

## Fixture comparison

[fixtures.py](fixtures.py) projects the earlier [batch rule list](../RE-008-block-batch-filter-115/README.md)
and its deterministic case generator into typed inputs. It uses the
specification's wrapper outcomes as callback inputs. It never supplies
a recovered signer or tries to implement the wrapper. The synthetic time
field holds an input index. Rejection records model only the observed
buffer ownership classes.

Of 12,000 batch fixtures, 1,131 flagged for map damage are excluded first.
Another 4,057 have the reserved capacity marker in at least one input.
The remaining 6,812 batches use valid Rust allocations in place of scripted
addresses and capacities. The test preserves keys, lookup order, round
selectors, floor, transaction counts and initial reference counts.
It checks callback order, output order, buffer reuse, retained payloads,
per-item reference counts and release of the final references.

| Outcome | Rows |
| --- | ---: |
| Known, block omitted | 7,554 |
| Stale | 1,823 |
| Callback rejected | 4,832 |
| Callback accepted | 176 |

The comparison covers 3,376 ring batches and 3,436 tree batches. It
compares to the published rule model. It does not rerun the instruction
interpreter for each fixture or compare uninitialized storage, allocation
failures, damaged maps or real admission behavior. No gate changes.

## Reproduction

Use Rust 1.95.0 with the Linux x86-64 target. The comparison stops at
unlinked objects. Only the independent Rust test program runs.

```sh
p=research/work-items/RE-008-i3926-batch-collector
python3 -B "$p/verify.py" --rebuild --test-model
python3 -B -m unittest discover -s tests -p test_consensus_batch_collector_115.py
```

The next code comparison should isolate the different ordering of the
success copy and error cleanup after the call at 0x2706020.
