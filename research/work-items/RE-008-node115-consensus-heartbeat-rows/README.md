# RE-008 · Which heartbeat row survives an equal key?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with local RE-008 changes.
This extends the [static heartbeat query](../RE-008-node115-heartbeat-query-static/EVIDENCE.md)
at the previously open ordering and reduction calls.

## Evidence

Change types: non-ui

Test results: [Offline validation](validation.txt) and
[consensus tests](../../../src/node115-consensus/tests/heartbeat_rows.rs).
The tests cover keys differing only in the last four bytes, missing and
filtered values, ratio versus age priority, invalid denominators, ordering
and duplicate keys at both sorting and storage boundaries. The inputs are
synthetic. No captured executable ran and no time source, keys, chain or
network access were used.

Proof of change: [The production query](../../../src/node115-consensus/src/heartbeat.rs)
accepts looked-up samples with precomputed age. It reuses the
[existing classifier](../../../src/node115-time-producer/src/heartbeat.rs).
The positive [records](records.json) include selected instruction bytes,
five calls in independently compiled Rust and one [raw body](bodies.bin).
Each of the five specializations of the public query in the test build
calls a matching Vec::dedup_by. Each of those 357-byte sections matches the
whole 0x5b2cf00 FDE without any masking or relocation. One interval is
attributed to rust-alloc. No additional direct helper is counted.

Runtime logs: [validation.txt](validation.txt). Run from the checkout with
rustc 1.95.0, Cargo and the offline dependency cache.

```bash
N=research/work-items/RE-008-node115-consensus-heartbeat-rows
python3 -B "$N/replay_heartbeat.py"
python3 -B "$N/probe.py"
```

[The replay](replay_heartbeat.py) authenticates the whole ELF, checks 63
instructions across 11 FDEs, follows the memcmp and long-sort slots and
revalidates six prior registered bodies. The release build uses ThinLTO,
overflow checks, an empty Cargo home and saved compilation units from the
executed integration test. It rejects a change at the equal branch, row
stride, swap or length write. These are comparison settings. They do not
establish the original build profile.

## Observations and interpretation

* At +0xa3 the registered 0x5a71e20 passes collected query state to
  0x4d55380. Calling it an update of heartbeat observations obscures the
  returned collection. The earlier call to 0x57d37c0 remains outside the
  new query. The existing periodic bucket model is a separate local policy.
* The +0x4c call reaches 0x5b72830. It obtains keys from 0x5138730 and
  invokes 0x5a30130 at +0x49 and +0x1f6. Both loops skip tag 3 before
  sorting. The tag at +24 is 0 for a missing key, 1 for age, and 2 for a
  ratio. Only tags 1 and 2 carry the f64 at +32. The prior
  [classifier contract](../RE-008-node115-heartbeat-query-static/RUST-CONTRACT.md)
  supplies the threshold, flag, sanitization and error order.
* For two through twenty retained rows the builder calls 0x53eb8e0. For
  at least twenty-one it calls through RELATIVE slot 0x64eb268 to the
  stable driftsort entry 0x4f3ca90, which calls 0x4f4b0f0. Both paths use
  the memcmp GLOB_DAT at 0x64dfb50 for 20-byte keys in 40-byte rows.
  The short sort takes the no-shift branch for nonnegative comparisons.
  The long path compares the same width at five observed sites.
* The +0x74 call reaches 0x5b2cf00 even when sorting is skipped. The first
  comparison combines sixteen and four bytes and branches on 0xffff.
  Equal adjacent rows exchange all forty bytes before the later slot is
  discarded. The compaction loop repeats this rule and writes the length
  at +0x160. Combined with stable ordering this keeps the last unfiltered
  row per key. Duplicate inputs test that helper independently of whether
  the native key iterator can supply duplicates.
* The builder reloads the resulting count at +0x83. At most 64 goes to
  VecDeque::shrink_to at 0x580ade0 with zero minimum. Above 64 it passes
  an owning iterator to 0x5169120 and writes 0x8000000000000000 to the
  leading word. The public API models this as the ordered tree arm.

## Reconciliation on main

The [new offline run](reconciliation.log) uses main
`6db0590d1e0349cead3be882449011d09258651d`. The consensus Rust changes
and tests are from Shaw Walters, commit
`224d1a3020521d27d75dfd5ea79575ed3e97e55c` in PR #11149. The later
proposal ordering, voting and timeout tests on main are retained.

The original replay stopped in `load_registry` because four linked helpers
now have no relocation list. Their complete linked sections must equal
the authenticated target bytes. The query and shrink helpers still use
the registered relocation checks. A second replay reproduced all five
357-byte sections, but the final file comparison rejected the changed Rust
symbol hashes. The replay now checks each complete caller and callee stem
and requires five distinct pairs. It compares the sorted offsets, relocation
types and addends independently of the final 16 hexadecimal digits in
each symbol. All remaining fields compare unchanged. The archived
`records.json` and `bodies.bin` retain their original hashes.

The [quorum](../RE-008-node115-consensus-qc-reader/README.md) and
[timeout](../RE-008-node115-consensus-timeout-reader/README.md) replays
reproduced their original reports. The existing bincode-fork wire types
retain ordered vote vectors. The new prefix readers deliver normalized
verifier types, the unconsumed suffix and the charge at each exit.
Reader and comparison tests use synthetic data.

## Remaining differences

The separate [Rust layout probe](probe.rs) compiles with the allocator
from the offline RE-002 lock. It reproduces the same reduction. The
[full negative sections and RELAs](unequal.json) retain 373 bytes for
the 374-byte builder and 390 for the 391-byte tree conversion. Both local
long sorts are direct calls where #115 uses an indirect call. The builder
also places vector loads differently. Neither earns a byte interval.
The 276/300 [direct helper result](../RE-008-node115-consensus-attachment-reader/records.json)
is unchanged. Native input lookup, age calculation, logging, original
collection ABI and full component identity are outside this result.
