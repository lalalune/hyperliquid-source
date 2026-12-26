# RE-009 · #3923 · Compiling all three apply_block functions

Component abci, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`.

## Result

[One Rust body](apply.rs) compiles for both state layouts and catch-up. This takes
the [offline emulation](../RE-009-i3923-apply-block-emulation-115/README.md)
and the [behavior model](../../../src/node115-abci/src/apply_block_115.rs)
as inputs. Each comparison covers a complete indexed FDE and a complete
unlinked compiler function. All three are extent mismatches. None receives
aligned byte credit, a relocation mask or a gate change.

| Node address | Node bytes / instructions | Rust bytes / instructions | Selected call sites | Edges including entry and return |
| --- | ---: | ---: | ---: | ---: |
| 0x5a04e40 | 6,072 / 1,183 | 6,470 / 1,305 | 21 | 44 |
| 0x5a06600 | 6,326 / 1,247 | 6,653 / 1,332 | 25 | 56 |
| 0x2d23610 | 8,204 / 1,580 | 8,551 / 1,638 | 31 | 82 |

## What was checked

The [verifier](verify.py) decodes all three node functions and their Rust
sections. It identifies selected node calls by direct destination or
RIP-relative slot and compiler calls by ELF relocation symbol. A compiler
can load a function address once outside a loop. The verifier tracks
such loads in callee-saved registers and intersects origins at joins.
It limits call selection to the range before the first cleanup pad in
each function's own exception table.

For each selected call, start at its return address and follow both
branches until the next selected call, return or trap. Apply the same
walk at function entry. The sets of next calls agree at each starting
point for each layout. These are static normal-flow edges. Unselected
calls fall through, no predicates are solved and unwind edges are
excluded. This can include infeasible paths. The test does not compare
the entire control-flow graph.

For example, insertion can lead to another insertion, disposal of a
replaced element or the summary call. The mismatch save has no path to
a normal return. Both history splits can precede post-processing. The
larger layout adds four conditional timing calls with stage arguments
1 through 4. The five layout-specific role pairs are pinned separately.

| Role | Compact | Expanded |
| --- | --- | --- |
| Begin | 0x5483850 | 0x5483f50 |
| Apply actions | 0x5486610 | 0x54864a0 |
| End | 0x54897e0 | 0x5486720 |
| Post | 0x5a07ec0 | 0x5a08720 |
| Save on mismatch | 0x4e4a740 | 0x4e46e40 |

Other checks cover the feature comparison at +0xb9a or +0x170a,
freeze field accesses before begin and after post (+0x10e8 or +0x1c58
and the following word), a locked counter increment at +0x10 and the
timing argument at +0x12a0. In each decoded function 18 stores through
rax between post and return cover offsets 0 through 248 exactly once.
The final byte store is at +248. This checks output coverage, not
the source values of those stores.

[records.json](records.json) contains section hashes, selected call
offsets relative to the function start, next-call sets, first pad
offsets, output stores and actual compiler relocations. The three binary
files contain only the Rust compiler's unlinked function sections.

## Catch-up at 0x2d23610

The [catch-up transition](../RE-009-node115-abci-catchup-transition/README.md)
and [writer analysis](../RE-009-node115-abci-writer-replacement/README.md)
describe a third specialization. It shares the compact state's guard
offsets. Its call sequence differs enough to need a separate role map.

- After begin at 0x2bdf270, the stored clock at +0x60 and +0x68
  supplies the cutoff for queue +0x40c0. The receipt collector at
  0x231bf90 follows the queue call. Check the two clock loads, queue
  address and 328-byte iterator stride in each body.
- Insertion runs inside the caller. Both bodies compare the row count
  against 32 before demotion and 64 after searching the ring. The
  projection follows both ring and tree paths to the action summary.
- The digest loop selects a time bucket, may create and replace a
  writer, and can skip publication if no writer is present. The
  projection follows the writer calls through the optional flush,
  including a check for the +0x32a byte comparison after the write.
- The two split calls are 0x2dd0b50 and 0x2dd1b80. The post call
  goes to the catch-up selector at 0x2d25620. The ordinary and
  expanded selectors have different addresses.

The comparison checks the presence and order of these operands and
calls. It does not track every argument through memory, prove the
threshold predicates for every input or compare writer contents.
The executor, queue, receipt, map and writer interfaces are inferred.
There is no file access in the probe. The shared mismatch save is
represented by a 32-byte request and a separate flag. All three
variants were compiled together. This changes the first two compiler
extents without changing their selected next-call sets.

## Action ownership in a separate build

The main model uses external joins and an opaque element. A second
[compiler probe](typed.py) tests whether the compact and expanded
callers can produce four known helpers together. It stages the
[slot and outcome layouts](../RE-009-node115-abci-outcome-map-conversions/probe/)
in scratch, retaining the original allocator. The payload iterator
owns vectors of 112-byte optional error slots. Each result vector
owns 64-byte outcomes. The join uses the repository's
[zip_equal](../../../src/node115-base/src/zip_equal.rs) with an
inline-never request. This variant uses ordinary vector iteration
instead of explicit optional rows. It does not test the emulation
packet's synthetic early-exit descriptors.

Rust 1.95.0 builds one rlib with four codegen units, optimization level
3, PIE and overflow checks. For both callers the verifier follows
direct E8 relocations to definitions from this same compilation. It
compares complete unlinked helper bodies, relocation positions, kinds
and addends with the [join](../RE-001-node115-foundation-zip/README.md)
and [conversion](../RE-009-node115-abci-outcome-map-conversions/README.md)
packets. The node check compares bytes outside those fields. The two
calls at +0x7d and +0xfd in the merged iterator drop also resolve to
the same outcome destructor on each side.

| Role | Node VA | Unlinked bytes | Relocations | Compact call offset | Expanded call offset |
| --- | --- | ---: | ---: | ---: | ---: |
| Payload iterator drop | 0x59ce450 | 436 | 10 | 0x412 | 0x453 |
| Equal-length join | 0x4e44ef0 | 224 | 7 | 0x4b2 | 0x516 |
| Outcome drop | 0x5b232a0 | 410 | 5 | 0x5cd | 0x62d |
| Merged iterator drop | 0x59d35b0 | 374 | 10 | 0x631 | 0x690 |

The last two columns are relative to the alternate Rust sections.
[typed.json](typed.json) records both sets of offsets. Including the
two additional iterator calls gives 46 and 58 next-call edges, all
matching in this projection. The alternate sections span 5,424 and
5,547 bytes. They remain unmatched. These counts overlap the main
comparison and must not be added to it. The helpers already have
registry entries. No new byte credit follows.

## Following the unequal-length cleanup

The catch-up variant uses another join specialization. The probe builds
it with one codegen unit and retains the vector conversions and drops
from the [foundation harness](../RE-001-node115-foundation-zip/layouts.rs).
The compact and expanded checks reuse the four-unit build above.

| Build | Caller to join offsets (node / Rust) | Node join | Cleanup chain after the assertion |
| --- | --- | --- | --- |
| One unit, catch-up | 0x55b / 0x5a8 | 0x26a1e90 | 0x26a8ab0 → 0x230f410 |
| Four units, compact | 0x503 / 0x4b2 | 0x4e44ef0 | 0x4e4df10 → 0x5b4e6c0 → 0x5b232a0 |
| Four units, expanded | 0x57f / 0x516 | 0x4e44ef0 | Same as compact |

The verifier starts from the caller's relocation to zip_equal and
checks the compiler's entire join call-site table against the node.
In both joins the range [0x90, 0xa9) has action zero and pad 0xab.
The call at +0xb1 releases the right-hand vector. Only the four-unit
join has an action-one entry covering this call. The one-unit vector
drop calls the outcome destructor directly at +0x63. The four-unit
version calls a Vec destructor at +7 and that calls the outcome
destructor at +0x43. The comparison follows each E8 field to the
symbol defined in the same build and checks the earlier unlinked bytes
and relocation shape at each step. A control redirects the cleanup
call to the join itself while preserving every definition.

These are separate compiler experiments. In particular, the one-unit
catch-up caller spans 9,393 bytes and is not registered. The comparison
does not claim a complete catch-up action graph, complete collection behavior
or a whole unwind match. The opaque error payload's
deeper drop behavior remains open. Use --rebuild for the compiler checks.

## Equal-length collection

The direct call at +0x7e in each join leads to a Rust alloc collection
routine. [collector.py](collector.py) follows that relocation in each
typed build and checks the corresponding node call. Both complete
compiler sections are saved without edits. These are dependency extent
mismatches with no byte credit.

| Join | Node collector | Node bytes | Compiler section | Rust bytes |
| --- | --- | ---: | --- | ---: |
| 0x26a1e90 | 0x231b370 | 886 | [catch-up](catchup_collector.bin) | 602 |
| 0x4e44ef0 | 0x5b30c10 | 787 | [live](live_collector.bin) | 763 |

The length check assumes valid iterator ranges. The verifier follows
the two end-minus-cursor operations from the incoming iterator at rsi,
the shifts and multiplications for strides 40 and 24, the unsigned
minimum and its multiplication by 64. This checks the size expression,
not the overflow or allocation failure handling.

For one iteration with both inputs present, the checker labels bytes
relative to the two cursor registers at the loop guards. It follows the
left fallthrough and the taken right backedge through register transfers,
stack spills and five output stores. Offsets 0 through 39 come from the
left row in order and offsets 40 through 63 from the right vector
descriptor in order. The three cursors advance 40, 24 and 64 bytes.
The tests swap two vector store sources without changing output coverage
and change the allocation shift. Both controls must fail on both node
bodies and both compiler sections.

This is a local data-flow check. It assumes disjoint buffers and the
observed cursor roles. It does not connect each initial cursor to a
caller allocation, verify all loop iterations or cover exhausted-input
and unwind behavior. The two compiler sections still have different
cleanup code from the node. See the collectors in [typed.json](typed.json)
for instruction offsets, symbols and compiler relocation records.

## Calling the catch-up end worker

The [joint build](worker_probe.py) replaces the catch-up end declaration
with the [applied-height worker](../RE-009-node115-abci-applied-height/README.md).
It shares the compact State layout and the three vectors of End instead
of the old stand-in result. The worker's epoch, history and staking
fields occupy former gaps at +0x80, +0x590 and +0xd88. The generated
source restricts catch-up to the compact layout. It uses the prior
worker's allocator, error model, limited writer, Chrono dependency and
compiler flags. This is a separate build from the main projection.

| Observation | Node | Joint Rust object |
| --- | ---: | ---: |
| Catch-up size | 8,204 | 7,982 |
| Worker call relative to catch-up | +0xced | +0xce4 |
| Worker size | 2,125 | 2,125 |
| Worker instructions | 425 | 418 |
| Producer call relative to worker | +0x50b | +0x510 |
| Producer output relative to rsp | +0x68 | +0x60 |
| Conditional release relative to worker | +0x685 | +0x68e |

At 0x2d242fd the node passes the mode-2 comparison in dl and selects
rsp+0x1a0 for the result. The direct call reaches 0x22ed900. The
compiler selects the same stack offset and its E8 field names the
worker in the same build. In both versions the height load at state
+0x28 follows the producer call. The diagnostic buffer is released
only for a signed positive capacity. The earlier standalone build
tested the zero and niche words separately.

The verifier tracks two straight-line copies. The worker moves 72
bytes from its producer slot into the output register's buffer.
Catch-up copies those words from rsp+0x1a0 to result offsets 48
through 119. The proof checks the register operands and byte origins
in each copy. It assumes the buffers and saved registers remain valid
across intervening calls.

[worker.json](worker.json) pairs the 42 relocation roles with the
prior target destinations. Each row gives node offset, node destination
or slot, compiler offset, field offset, type and addend. The comparison
uses the End drop symbol for the previous Round role. Only 356 byte
positions agree across the complete unplaced worker and node body,
without masking. Neither this body nor its caller gets a new window.

The call and return contract supports an end-of-block role for this
worker. Its sysroot-only location evidence and the absence of a
source-level owner leave the component assignment open. This check
does not establish whole-worker identity or identical cleanup paths.

## Limits and reproduction

Field names and the extern Rust signatures are projections. Payload
niches, resource ownership, type identities and formatting are not
recovered exactly. The logging interface is a boundary and allocator,
panic and drop paths differ. There is no link to a live implementation.
The mismatch path contains the observed filename literals only. Neither
the node nor the generated object is executed.

From the repository root on Linux x86-64 with Rust 1.95.0, Python 3.12,
Capstone 5.0.7, pyelftools 0.33 and a writable work directory:

```sh
p=research/work-items/RE-009-i3923-apply-block-pair-115
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py tests --only tests/test_abci_apply_block_pair_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The worker rebuild also uses the locked offline Chrono graph from
node115-base. The main build uses the maintenance thread allocator and
checks two clean object builds, including the relocation tables.
Controls change a callee, swap split roles, alter hoisted pointer
relocations, remove an edge, change timing arguments and move the
final result byte. The next comparison should isolate the payload
and merged iterator drops, which are separate calls in the node.
