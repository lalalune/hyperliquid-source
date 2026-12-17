# RE-001 #3906 · Histogram merge bounds and retry

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation review of the RocksDB statistics dependency. Main
`6bda0c3c6e9026640fc44e277d70b5539eefa01e` and PR #11225
`b36343465c3f6b158f4395cc74162c2d088806ca` (review head, shallow history).

**No active RE blocker found.** The PR prevents partial mutation in a
deliberately damaged Python fixture. No short-list producer was found on the
traced native path or among current model callers. The native refusal
observed in control flow concerns different names.

## Static evidence (ELF VAs)

* At `0x606c140` the initializer builds the vector at `0x6505d20`.
  Two seeds plus 107 pushes give **109**. On the fresh-vector path
  `0x606c100` loads 3.0. At `0x606c041` the saved double advances by
  1.5× independently of the integer rounding. The unsigned-below branch
  at `0x606c05d` exits when the next double exceeds 2^64. The log gives
  both sides of the crossing. `0x606b080` stores (end − begin) >> 3 at
  inner+0x390. This assumes successful initialization and normal FP mode.
* Source and destination meet at `0x6070595`. The constructor at
  `0x6071a85` passes this+0x60 to `0x60716d0`. The subtract/jae loop
  starting with 0x34 constructs 53 physical records per shard at
  +0x598 with stride 0x3c8, ending at +0xce00 within stride 0xce40.
  Physical capacity differs from the public ID range (see
  [statistics packet](../../RE-001-statisticsimpl-vtable-115/README.md)).
  Both the shard slot (`0x60717a7`) and fresh result (`0x607053b`) call
  the same count initializer on outer+8. For a valid ID the builder
  calls the typed wrapper directly once per shard (1 << shard_bits).
  No name check occurs on this edge.
* The virtual entry at slot +0x28 [checks names](../merge_entry.txt).
  Both +0x38 accessors equal to `0x606af40` take the fast path.
  Otherwise each default contributes the literal at `0x43fa67`, each
  override contributes its return value, and `0x606be85` compares
  destination and source with strcmp. Two equal custom names also pass.
  Mismatch returns at `0x606be98` before locking or updating fields.
  With pure accessors and no concurrent changes the next valid merge
  therefore starts from the original state.
* The [wrapper](../merge_wrapper.txt) locks the destination and passes
  both inner pointers. The [inner routine](../merge_inner.txt) updates
  unsigned extrema and adds sample count, sum and sum of squares before
  even checking the destination bucket count for zero. Slot +0x50
  (`0x64d2bd0 → 0x5eeb2e0`) reads outer+0x18, exactly the sample count
  at inner+0x10 updated by `0x606b208`. The loop instead tests
  **destination** inner+0x390 at `0x606b21f` and reloads it at
  `0x606b249` for unsigned jb after a 32-bit index increment. Each
  iteration adds a source qword at 8×(i+5) to its destination counterpart
  modulo 2^64. Normal indices 0..108 span inner [0x28,0x390), last
  qword +0x388. There is no source count comparison, immediate 109 cap
  or native list-length rejection. Zero skips only buckets.

## Model controls and reproduction

From the repository root with both commits present, inspect
`git show refs/remotes/origin/review-11225 -- tools/histogram_stats_115.py tests/test_histogram_stats_115.py`
and compare those paths with main. Only the two reviewed Python files
are extracted per revision. Run after `make index fde-index`:

```sh
p=research/work-items/RE-001-histogram-stats-family-115/merge-proof
bash "$p/replay.sh" > work/merge-replay.log
diff -u "$p/offline.log" work/merge-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) includes FDE context, relocations, selected
caller bytes, nine fresh objdump comparisons (skip two file header lines,
no instruction masks), model/test blob IDs and the expected failing
cross-test (temporary path removed). Python 3.12.3, GNU binutils 2.42.
Cargo +stable 1.97.1 (c980f4866), rustc +stable 1.97.1 (8bab26f4f)
available. No Rust target in this change. No captured execution or gates.

Main passes 117 checks. The review suite fails on main at list indexing
and passes 119 checks on the PR. [Retry probes](retry.py) start with 10
and attempt to merge 20. A short list on main leaves updated scalars
but no bucket addition. A later merge of 1 and UINT64_MAX yields count
4, sum 30, sumSq 502 across only three bucket entries. Long lists lose
the extra entry silently. The PR raises ValueError for both lengths on
either side before mutation. After restoring any injected destination
tail, the retry gives count 3, sum 10, sumSq 102 and bins 0, 5, 108.
Name mismatch takes priority on both revisions, even with a short list.

`git grep -n histogram_stats_115 -- tools tests` finds the direct test and
comment references. The model constructor allocates 109 entries and
ordinary add/merge preserve length from well-formed inputs. The statistics
vtable model uses its own HistogramRecord. This review does not establish
all indirect callers, initialization order across translation units or
concurrent behavior. A next check would trace actual nondefault name
accessors reaching the virtual edge.
