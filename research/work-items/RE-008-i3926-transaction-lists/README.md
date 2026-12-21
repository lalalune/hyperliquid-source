# RE-008 · Clocked transaction lists on Linux #115

Issue #3926. Base `812a59632269232567982c2a0b0e8c8db74c7ee4`.
The [clocked counts](../RE-008-i3926-clocked-counts/) narrowed two
related size differences to the lifetime of output borrows. This packet
asks which borrows account for three remaining report shapes with
transaction lists. It updates the existing comparisons in place.
The earlier builds, their mismatch records and original pins remain
available. No new function range or acceptance gate is added.

Node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured image was read statically. All executed programs are
independent Rust probes or existing offline integration tests.

The [missing-key](../RE-008-i3926-mempool-event-reports/),
[received group](../RE-008-i3926-block-transaction-report/) and
[committed list](../RE-008-i3926-commit-batch-reports/) studies identify
the producer sites. Each recorded unequal extents. Their other entries
keep their original comparisons. The separate consensus error map at
0x25fbb90 remains an extent mismatch.

## What changed

| Writer | Address | Earlier bytes | Matched bytes | Raw equal | Fixed equal | References | Jumps | Unwind sites |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Missing transaction keys | 0x25f2530 | 1,636 | 1,598 | 1,480 | 1,478 | 30 | 50 | 7 |
| Received block groups | 0x25ee1d0 | 2,363 | 2,353 | 2,195 | 2,193 | 40 | 71 | 9 |
| Committed blocks and transactions | 0x25f31e0 | 1,875 | 1,876 | 1,737 | 1,732 | 36 | 57 | 8 |
| **Total** | | **5,874** | **5,827** | **5,412** | **5,403** | **106** | **178** | **24** |

These are complete function comparisons. None is raw-equal. The 106
external references occupy exactly 424 bytes. Every byte outside them
matches, including internal branches and padding. Each object has the
compiler's zero placeholders. The verifier follows the local link,
resolves each operand and tests the placement at the reference address.
Earlier negative measurements remain reproducible with the same inputs.

1. **Missing keys**. [The compact writer](keys.rs) keeps the vector
   after the prefix for zero entries. A nonempty list writes the first
   key separately. All remaining keys keep input order. At +0x16b the
   zero test skips the two loads at +0x204 and +0x208 to reach +0x20c.
   The producer normally bypasses this report for an empty list.
2. **Received groups**. [The nested writer](groups.rs) loads the
   writer before the first-group test. The first pair skips the comma.
   Later pairs take the writer again after the comma. The transaction
   slice is captured before its field separator. Handling its first
   element separately reproduces the error path shared with the block
   key. The outer empty path goes to +0x671, skipping the loads at
   +0x669 and +0x66d. Groups with zero transactions remain present.
3. **Commit**. [The tuple](commit.rs) keeps the active serializer in a
   caller-owned slot. A [generic start method](commit_start.rs) opens
   the five-field tuple and writes its first label. At +0xc5 and +0xca
   the tuple and serializer are stored. The first label uses the live
   output pointer and length. The second label takes fresh values at
   +0x128 and +0x12c. The two hash lists remain distinct.

All serializer changes live in disposable build copies of the licensed
dependencies. The original formatters and retained applications remain
independent controls. The source organization and the selected inlining
choices are reconstruction hypotheses. No whole-program or consensus
gate claim is made.

## Replay results

| Case | Observed and additional rows | Output bytes | Additional short-write checks |
| --- | ---: | ---: | ---: |
| [Missing keys and earlier event fixtures](keys.log) | 60 + 1,536 + 11 | 385,049 | 1,390 |
| [Received groups](groups.log) | 53 + 24 | 388,000 | 5,190 |
| [Commit and cleanup](commit.log) | 29 + 56 | 849,843 | 9,216 |
| **Total** | **1,769** | **1,622,892** | **15,796** |

The row counts include the original probes' sibling reports. The
commit checks cover both the inner tuple and the timestamped record.
Stock serialization and the projected programs agree on output,
including escaped strings, empty lists, duplicates and boundary lengths.
The test and retained links produce identical comparison records for
each case. [The regression tests](../../../tests/test_transaction_lists_115.py) perturb each of the 5,827 bytes,
six properties for each operand and four properties for each exception
entry. [The verifier](verify_lists.py) also checks the original helper
identities, tables, caller paths and the earlier negative objects.

Outstanding callee extents include the file accessor (301/354),
flush (328/346 for missing keys and groups, 325/346 for commits),
the consensus error encoder (10,330/10,646) and the additional
number formatter (393/492). No matched bytes are claimed for them.

## Reproduce on Linux x86-64

Use the pinned checkout above with the #115 comparison image,
submodules, offline Cargo cache, Rust 1.95.0, LLVM 22.1.2, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Run from the checkout root.
The regression tests include the three compiler comparisons.
The loop below shows how to run the individual cases separately.

```sh
p=research/work-items/RE-008-i3926-transaction-lists
export GIT_CONFIG_GLOBAL=/dev/null CARGO_NET_OFFLINE=true
sha256sum --quiet -c "$p/inputs.sha256"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B tools/run_tests.py tests --only test_transaction_lists_115.py
for record in keys groups commit
do
  python3 -B -u "$p/build.py" "$record" --repeat --controls
done
```

The declared dependencies include the existing mempool-event,
block-transaction, commit-batch and clocked-counts packets, plus
the tools and source models they use. [The input list](inputs.sha256)
pins 189 files from this revision. New code uses the MIT license.
Upstream sources retain their notices.
