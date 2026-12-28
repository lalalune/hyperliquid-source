# RE-012 #3927 · Freeze writer at 0x4fcb590

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis on main `73a80c379a04`. The function ends at 0x4fcbe58.
The node is read as data. Only independently authored probes are built.

The call at 0x5a6ea10 in the runtime worker reaches the wrapper at
0x4f122c0. Its calls at 0x4f1234c and 0x4f12b02 reach this writer.
The [exchange inventory](../RE-010-i3919-exchange-owned-inventory/README.md)
attributes the exchange.rs:607 location to the inlined assertion.
Registering the full runtime extent removes the overlapping 2,248-byte
exchange estimate from the generated README table.

## Where does the writer unwind after a second failure?

The writer calls apply at +0x205. It saves the replies before dropping
the other fields, constructs an 80-byte result, releases the write lock
and records timing. Sampling can acquire a second mutex at +0x577.
On a failure while draining samples, +0x77c saves the exception and
+0x783 tries to release the mutex. The slow path calls through slot
0x64e0f38 at +0x79f. Both paths reach the outcome destructor at +0x790
on success. A nested failure of either call selects the same negative
filter and lands at +0x7a7, calling panic_in_cleanup through 0x64df4c0.

The [previous Rust variant](../RE-012-i3927-freeze-writer-unwind/)
has the right ownership behavior but uses a separate abort pad for
the outcome. Sharing the equivalent filter and abort block with the
unlock path reproduces the target exception table. The older
[layout variant](../RE-012-i3927-freeze-writer-layout/) still misses
a vector release in 36 cases. Its evidence and the original 2,261-byte
[wave 34 candidate](../RE-012-node115-node-runtime-profiled-locks-wave34/)
remain available. The latter stays in the registry as prior_candidate.

## Reproduction and limits

The unmodified ownership build has 2,255 bytes. Moving the pointer and
result copies alone still left a 2,250-byte body with different register
allocation. The installed LLVM MIR round trip lost exception labels.
For this function alone [preferences.cpp](preferences.cpp) supplies six
preferences to LLVM's greedy allocator before it assigns registers.
It accepts every virtual register. It edits no instruction or byte.
[compiler.py](compiler.py) checks the post-ThinLTO function digest, ignoring
only numeric private suffixes. It delays materializing the mutex pointer,
uses an empty tied operand for its register, reverses an equality test's
operands, orders the independent result stores and splits the unscheduled
timestamp copy into eight and four bytes. The probe assumes an initialized
12-byte timestamp and valid lock and engine layouts. No target input is
passed to the compiler. These choices reproduce code generation for this
probe and do not identify the original source or compiler options.

[verify.py](verify.py) checks every compiler symbol, addend and relocation
kind against the ownership build and validates instruction operands against
36 bindings observed in #115. It places only disjoint, zero-initialized
four-byte fields using S + A − P. Four REPORT accesses have addend 20,
selecting the word at +24. All other addends are −4. [records.json](records.json)
retains the unplaced body, all differing offsets and unwind record.
[placed.bin](placed.bin) is the placement result. No byte mask is used.

| Check | Result |
| --- | ---: |
| Instructions and calls | 443 and 46 |
| Equal bytes before placement | 1,980 / 2,248 |
| Equal bytes outside 70 relocation fields | 1,968 / 1,968 |
| Equal bytes after placement | 2,248 / 2,248 |
| Normalized unwind fields | 6 / 6 |
| Return projections | 168 |
| Initial and nested cleanup failures | 60 and 188 |

The projection evaluator reads the placed body. The cleanup evaluator
uses the object and its exception table with opaque call roles. It also
checks the negative control and replays the 13 earlier cleanup helpers.
These cases cover selected paths. They cannot establish independent
linking, transitive behavior of apply, concurrent execution, runtime
ownership or component identity. The component gate stays open.

From the repository root with the pinned node, Rust 1.95.0, the offline
Cargo dependencies, LLVM and Clang 23.1.5 with headers, and Python with
Capstone, run the following commands. See [offline.log](offline.log)
for results and [the tests](../../../tests/test_node_runtime_freeze_writer_placement_115.py)
for corruption controls.

```sh
python3 -B research/work-items/RE-012-i3927-freeze-writer-placement/verify.py
python3 -B tools/run_tests.py --only test_node_runtime_freeze_writer_placement_115.py
```

## Evidence

Change types: non-ui

Test results: Linux x86-64, main 73a80c379a04 with this change.
All 34 tests in eight files passed. The placement tests passed again
after adding caller checks. Catalogue verification and inventory
reproduction passed. Repository verification stopped at the pre-existing
packet digest mismatch for src/evm-rpc/src/handlers.rs before the full suite.

Proof of change: [The object record](records.json) and
[the recount](../RE-012-node115-node-runtime-function-inventory/freeze-writer.log)
show the full 2,248-byte writer comparison and the 29 remaining uncovered
functions. [The relocation audit](../RE-012-i3927-relocation-audit/freeze-writer.log)
reports zero differing extents across registered runtime bodies.

Runtime logs: [Offline builds, replay and test output](offline.log).
