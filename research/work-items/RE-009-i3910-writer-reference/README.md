# RE-009 #3910 · Archive writer, lookup and RPC references

The [existing reference checker](../RE-009-i3910-storage-reference-check/)
accepts **106 of 115 operands**, up from 83, with no previously accepted
operand lost. The lookup serializer now passes all eight checks. Its 274
bytes also agree when both names and all six calls are predicted with the
seven windows withheld together.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. The same seven FDEs already occupy 4,901 bytes of
the Storage inventory. No new window, registry change or gate credit.

| Start | Caller | Bytes | Prior | Now | Unique | Ambiguous | Misses |
|---|---|---:|---:|---:|---:|---:|---:|
| 0x3d5ca00 | DbKind Debug | 44 | 2 | 2 | 0 | 2 | 0 |
| 0x57c49f0 | height row | 1,840 | 33 | 36 | 31 | 5 | 3 |
| 0x57c5120 | transaction row | 1,967 | 36 | 39 | 34 | 5 | 1 |
| 0x57e9350 | DbKind Debug | 44 | 2 | 2 | 0 | 2 | 0 |
| 0x5b57740 | transaction lookup | 274 | 2 | 8 | 8 | 0 | 0 |
| 0x5b57860 | forward | 406 | 3 | 8 | 8 | 0 | 3 |
| 0x5b57a00 | RPC constructor | 326 | 5 | 11 | 8 | 3 | 2 |
| **Total** | | **4,901** | **83** | **106** | **89** | **17** | **9** |

The [review records](records.json) contain 43 code, 56 symbol, five data
and two table agreements. Three complete windows total 362 bytes under
that rule. The two Debug copies still have duplicate data assignments.
Only the lookup has an independently unique complete assignment in this
experiment. Raw compiler sections agree at 4,528 positions. Filling only
singleton proposals yields 4,809 matching positions. Coincidentally equal
placeholder bytes contribute to those raw counts.

## Rust links

* [lookup.sh](lookup.sh) retains both compact and named encoding of the
  [typed EvmTxLookup](../RE-009-i3910-archive-lookup-writer/code.rs) in
  the [Vec serializer driver](../RE-005-node115-wave20-rmp-serde-a-census/harness/bin_vec/).
  A 12-unit ThinLTO executable supplies the two 735-byte length routines,
  the 1,201-byte string writer twice and the 405-byte unsigned writer
  twice. It uses rmp 0.8.14 throughout. This supplies another compiler
  source for the unsigned body without identifying the production version.
* [forward.py](forward.py) and [writers.py](writers.py) combine the
  [archive projection](../RE-009-i3910-archive-cross/), [typed scanner](../RE-009-i3910-writer-match/joint/),
  [table writers](../RE-009-i3910-storage-dec24-row-writes/) and rolling
  tuple writer in one 32-unit ThinLTO static library. The forwarder now
  has an optional 176-byte writer and passes one UTC reading by reference
  while logging the time and borrowed block. The [clock](clock.sh) uses
  Chrono 0.4.38 with the same serde rlib as the archive. Each table logs
  its own key and value types. The two local entry points use ordinary
  Rust names, avoiding the indirect references introduced by exporting
  those functions. The call at +0xaa resolves to the same compiler
  section as the measured height write. The call at +0x114 does the same
  for the transaction write. The block store at +0x150 remains 1,355 bytes.
  The 992-byte block remains a projection. Its wire conversion, cache
  and transaction resolver retain the archive probe's stand-ins. The
  RocksDB wrapper is real Rust linked against the existing declarations
  for native FFI. The archive is inspected as ET_REL members only.
* [router.py](router.py) adds the [group](../RE-009-node115-db-router-callers/)
  to the [shard-router projection](../RE-009-i3910-router-reference/).
  It retains the three-variant writer, registration release and lazy writer
  accessor. The executable supplies the 874-byte open, 883-byte hourly
  transition and four calls to 153-byte route releases. Rust's drop
  order is observable. The field names and type witnesses are inferred.

The three programs are compiled separately. Each contributed window is
one complete STT_FUNC from one program. A successful form in another
build cannot repair a mismatched field. Cargo package identities, body
placement in the final node, runtime behavior and full transitive
linkage remain open.

## Independent placement and limits

[blind.py](blind.py) takes only starts, lengths and operand offsets from
the old rows. In both passes, the candidate code index sees all 115
operands replaced with the same byte, first 0xcc and then zero. The
displacement reader sees all seven ranges filled with 0xcc. The two
candidate sets must agree. Every mask must be exactly the set of
compiler four-byte RELAs with empty placeholders. All other bytes must
agree. [compiler.json](compiler.json) preserves the unplaced sections
and candidate sets for P + 4 + displacement, including GOT slots.
[comparison.json](comparison.json) retains predictions and actual values
separately. Misses include wrong singleton proposals.

[resolve.py](resolve.py) uses calls outside the seven windows. It checks
the two names against the JSON serializer at 0x5b57620 and all six
MessagePack calls against 0x4d6d890, following the disjoint users in
[point placement](../RE-009-i3910-point-placement/). Each rolling call
has 33 first-level candidates. An independent census of the [line
compiler sections](../RE-009-i3910-archive-lines/) distinguishes the
typed line targets by fixed bytes and the daily line's block serializer.
Only one rolling body per type calls that line target at +0x13d.
The daily assignment also agrees with the disjoint user at 0x51fc3e0.
The release calls are filtered by the writer and tree calls in
0x5b0de90, 0x57c5cf0, 0x57c58d0 and 0x57c6110. This leaves two
indistinguishable 48-byte-entry releases. Neither is assigned by order.
The repeated directory literal, both Debug pools and unresolved copies
of scanner and cleanup functions also remain ambiguous.

The original classifier's code class is bounded. Its candidate search
can retain multiple destinations, including a fallback when direct
callees fail to distinguish the copies. [children.py](children.py)
therefore checks direct E8/E9 edges one level deeper, after revealing
the target. Across the 23 recovered references it finds 113 matching
child bodies outside their own relocations, 21 matching
`_Unwind_Resume` imports and **28 size mismatches** counting repeated
uses. All 48 direct children of the six lookup calls match at this
level. The writer's three inner line functions still measure
786/819, 664/712 and 521/578 bytes. Eight release edges still reach
282 bytes against 360 at 0x5b1f1c0. The [full diagnostic](children.json)
is separate from the prediction. It excludes indirect calls, nested
data and deeper descendants.

| Outstanding fields | Target | Compiled / target bytes |
|---|---|---:|
| Height +0x3df and +0x574 | 0x57d00b0 | 788 / 405 |
| Height +0x5d3 and transaction +0x61e | 0x58287c0 | 370 / 373 |
| Forward +0xe4 | 0x5adfc70 | 20 / 235 |
| Forward +0x171 | 0x43ccd70 | 20 / 71 |
| Forward +0x184 | 0x5b222f0 | 469 / 555 |
| Group +0x27 and +0x3c | 0x57c58d0 and 0x57c6110 | 1,053 / 1,056 |

## Falsifiers and replay

[Controls](controls.json) preserve the compiler regressions. At 24
units the integrated library gets both unsigned calls and loses both
1,438-byte trackers to 1,380-byte variants. Exporting both row entries
keeps the two writer windows but changes the forwarder to 408 bytes.
The 16-unit lookup gets 4/8. Keeping the outer record-drop entry gets
9/13 on the group. Moving the pending field first gets the two routing
functions but loses all four release calls. Eight damaged review
records must fail the unchanged checker.

The selected programs and the controls were compiled offline with one
low-priority CPU on an existing Linux worker. No captured or generated
executable ran. [linux.log](linux.log) excerpts the second build with
the scratch root redacted. Two sets of object files produced identical
selected records, compiler projections, candidate sets and child
comparisons. The second compilation reused the archive dependency
cache. The static comparisons used Python 3.12.14, Capstone 5.0.7,
NumPy 2.4.4 and pyelftools 0.33. See [replay](replay.log), [second
build comparison](repeat.log) and [direct children](children.log).

From the repository root, with the node present, the saved records
can be checked without rebuilding.

```sh
p=research/work-items/RE-009-i3910-writer-reference
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
python3 -B "$p/children.py"
```

To recompute the candidate sets and every nested classification from
compiler objects, use Linux x86-64 with Rust 1.95.0, GNU binutils,
libclang and the locked Cargo inputs available offline. The optional
second argument to build.sh is a previously built archive dependency
directory containing `deps/release` and `evm/release`. Omitting it runs
the two dependency builds from the archive probe.

```sh
p=research/work-items/RE-009-i3910-writer-reference
out=work/writer-reference-fresh
WRITER_CONTROLS=1 bash "$p/build.sh" "$out"
python3 -B "$p/check.py" --build "$out" --controls
python3 -B "$p/children.py" "$out"
```
