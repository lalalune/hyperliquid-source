# RE-012 #3927 supervised thread closures

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static work on main 442ad716c2 plus this change. No captured program ran.

## Which callback owns the client-block cleanup?

The [launcher census](../RE-012-i3927-thread-forever-census/) finds two
`node handle client blocks` launches at 0x2aee360 and 0x2cb9890. Both pass
the same table, 0x64471a0. Its drop is 0x2a93c50 and its call is
0x2a92960. The table specifies 1,816 bytes with alignment 8.

One [Rust closure](clients.rs) emits both functions and that layout.
When dropped before use, the closure releases three owners at offsets
0, 0x6c0 and 0x6e0 through 0x2aaea40, 0x2a93270 and 0x2ac6c80.
On invocation it passes the first owner by address, moves 32 and 40 bytes
from the other two fields, and passes the initial round at +0x708 and
selector at +0x710. GOT slot 0x64e71d0 leads to the [replay worker](../RE-012-node115-gossip-replay-worker/)
at 0x5a6e1e0. The callback drops the first owner on return or unwind.
The test service exercises these transfers. Its internal release order
does not establish the worker's implementation.

The 95-byte drop and 137-byte call agree on 67 and 117 bytes outside
seven and five four-byte relocations, respectively. Filling PLT32 and
GOTPCREL with S + A − P at the declared #115 addresses recovers all
232 bytes. Both unwind records agree on range, CFA, CIE, personality,
LSDA and types. The initial library probe used indirect drop calls and
gave 100 and 139 bytes. The unlinked binary probe keeps the three
destructors local. Their contents and the service are opaque.

Two older comparisons remain reproducible, but their names and types
are unreliable. The [codec stand-in](../RE-002-i11389-four-drop-partials/)
does not identify the drop as an h2 codec. The [spawn stand-in](../RE-012-node115-node-runtime-drop-glue-p01/)
uses a 16-aligned owner which cannot explain this table. An erased
`FnOnce` accounts for both functions together. The older registry owners
are retained. No additional function windows or ownership credit are claimed.

## Scope of the table comparison

[verify.py](verify.py) rechecks the launcher census against the pinned ELF.
[witness.py](witness.py) follows each constructor's PC32 relocation into
the compiler object and the absolute method relocations to their function
symbols. Every table has size 32, alignment word 8 and a call at +24.
The alerter has a null drop. The other five have a drop at +0. Raw file
bytes agree across all 192 bytes, including zero pointer storage.
All eleven RELATIVE offsets, kinds and addends are checked separately.
Addends come from #115 placement. This does not prove independent linking.

| Probe | Table | Capture bytes | Constructor field | Drop and call sizes, build / #115 |
| --- | --- | ---: | --- | --- |
| Client blocks | 0x64471a0 | 1,816 | local +172 | 95 / 95, 137 / 137 |
| [Artifact updater](../RE-012-i3927-artifact-start/) | 0x649dc38 | 24 | 0x4ec71b0 +1287 | 16 / 16, 2,506 / 2,795 |
| [Time lock alerter](../RE-012-i3927-node-runtime-dec24-wave43/) | 0x64b87e0 | 24 | 0x5a69e60 +1529 | none, 19 / 14,035 |
| [Slow ABCI driver](../RE-012-node115-slow-abci-driver-start/) | 0x64b8a00 | 184 | 0x5a6cbc0 +667 | 305 / 276, 439 / 3,935 |
| [State saver](../RE-012-node115-visor-state-save-thread/) | 0x64b8b18 | 8 | local +40 | 16 / 16, 524 / 524 |
| [Message forwarder](../RE-012-i3911-forward-start/) | 0x64b8df8 | 152 | 0x5a79040 +569 | 134 / 123, 1,796 / 2,760 |

The four non-inlined constructors agree outside recorded displacements.
The two local constructors only establish the coercions for the paired
inlined launches. The alerter's other reference at +1762 selects a
different 40-byte object. The artifact compiler puts its table at +176
in a merged 304-byte section. Its launcher uses the prior branch-weight
experiment. A [second build](artifact-repeat.json) gives a 2,630-byte
callback. The repeat check ignores only artifact symbol hash suffixes,
anonymous symbol hashes and the rejected callback's code and fields.
It still checks the parent, table, slot and drop, and fails for review
if the callback reaches the target size. The two unequal callbacks are
preserved verbatim. Neither is the [separate loop build](../RE-012-i3927-node-runtime-dec25-wave1/).

Only five of eleven methods match in these builds. Four tables enter the
[runtime vtable inventory](../RE-012-node115-node-runtime-vtable-closure/).
Three cover previously missing [data destinations](../RE-012-i3927-relocation-audit/).
The two counts use different populations. Service bodies, private types,
linking and whole-component equivalence remain open.

## Reproduce

Use the repository root, Python 3.14, NumPy, Capstone, Rust 1.95.0,
LLVM 23.1.5 tools and the existing offline build inputs. The retained
[compiler records](compiler.json) support replay without Cargo.
The fresh builds run sequentially in temporary directories under work/.

```sh
P=research/work-items/RE-012-i3927-thread-closure-tables
python3 -B "$P/verify.py"
python3 -B "$P/verify.py" --rebuild
rustc +1.95.0 --edition=2021 --test "$P/clients.rs" -o work/client-closure-test
work/client-closure-test
python3 -B tools/run_tests.py --only test_node_runtime_thread_closures_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: [Offline replay](offline.log) covers eight launches, six
tables, 192 byte mutations and 33 changed, moved or omitted pointers.

Proof of change: [Comparisons and placements](records.json) include
the two client paths and all six unequal method extents. The registered
[tables](tables.bin) contain only extracted object bytes.

Runtime logs: [Offline build, ownership test and audit](offline.log).
