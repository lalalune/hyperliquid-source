# RE-008 #3926 | Two clocked counter reports

The mempool size and request-expiry reports both write unsigned counts,
then a list. Can a source build reproduce the decimal writes and the
distinct empty-list paths? Both complete writers now match after
placement of external references. The original unequal objects and a
second, equal-length control remain available.

The reference is Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b14133bc4a6ba38ab6a01b770bc12e3378556c4c`. Addresses below are ELF virtual
addresses, end exclusive. The captured image was read statically.
Only independent local Rust programs ran.

| Writer | Range | Old object | New bytes | Raw equal | Fixed equal | References | Branches | Exception ranges |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [Size stats](records.json) | 0x25f51f0..0x25f65de | 5,204 | 5,102 | 4,716 | 4,702 / 4,702 | 100 | 157 | 20 |
| [Pruned rpc request throttle](expiry.json) | 0x25edbb0..0x25ee1c6 | 1,565 | 1,558 | 1,443 | 1,430 / 1,430 | 32 | 52 | 11 |

On these two FDEs, zero functions are raw-equal, two are equal after
relocation and zero remain unmatched. Of 6,660 bytes, 6,159 already
match in the objects. The only adjusted fields are 132 four-byte
external references, each checked against its own symbol or data role.
All 6,132 bytes outside those fields agree. This includes internal
branches, register encodings and padding. The [size](../../byte-windows/consensus-mempool-size-record.json)
and [expiry](../../byte-windows/consensus-request-range-reports.json)
entries keep their original identities and foundation allocation.
No additional intervals, helper credit or component gate changes.

## What the callers establish

- At 0x2e0f8e8 the step reports six labelled counts and the ordered
  arrival times of proposable transactions. The clocked record borrows
  a 184-byte tuple. The [original size analysis](../RE-008-i3926-mempool-size-record/)
  checks that caller and the collection and sort paths. The report
  time is independent of the step time in the observer.
- At 0x2e0ff5e the sweep reports the request book sizes before and
  after expiry, then the expired ranges that were still pending.
  A completed request can lower the count without appearing in the
  list. The [request analysis](../RE-008-i3926-request-range-reports/)
  and [caller checks](../RE-008-i3926-request-range-reports/range_paths.py)
  establish the two count slots and the list with 40-byte stride.

The new [size](put.rs) and [expiry](expiry_put.rs) entry points keep
these input shapes and the successful line-write path. The size result
uses a map closure and the expiry result an explicit success branch,
as in the respective earlier builds.

## Reproducing the length reads and list edges

The [six-count prefix](counts.rs) and [two-count prefix](expiry.rs)
append an itoa-formatted slice, then apply a Rust `compiler_fence`
with acquire-release ordering. This experimental compiler constraint
keeps the length read after the append. Neither x86-64 function has
a hardware fence there. This work makes no inference about atomics,
concurrency or the original source syntax. The length reads are at
+0x249, +0x340, +0x437, +0x52e, +0x628 and +0x728 for size, and
+0x1b2 and +0x218 for expiry.

Both compact serializers reborrow the writer for the prefix and keep
the existing reference for an empty list. If the list contains an
entry, serialization of its contents can use the outer serializer.
The closing bracket uses a fresh borrow after the loop. The
[size frame](frame.rs) peeks at the first pair, opens it only if
present and advances the iterator once after writing it. The expiry
frame uses the first range returned by the iterator. At +0x257 in
the expiry writer, zero items jump directly to +0x31b. Nonempty
input instead goes through +0x290 and +0x317 before the same check.

The two scripts use disposable copies of the licensed dependencies
from the preceding packets. The [compiler driver](program.py) builds
the test and retained programs separately. Each program produces its
own inline remarks. The [size build](build.py) selects the prefix
and line wrapper by symbol. The [expiry build](expiry.py) replays
the two earlier passes for the prefix, request, error handling and
formatting edges. These choices are experimental. The builders read
no target instructions when selecting edges. The raw [size](writer.bin)
and [expiry](pruned.bin) sections contain the zero placeholders emitted
by the compiler.

## Three negative controls

The builds reproduce the earlier [size object](../RE-008-i3926-mempool-size-record/writer.bin)
and [expiry object](../RE-008-i3926-request-range-reports/pruned.bin).
Their full comparison logic still runs, including its original
instruction-index mappings. The current registry refers only to the
new complete objects.

The [reload control](reload.bin) has the new decimal reads and
all 1,202 instruction starts of the size writer. The generic serializer
reloads the buffer even for the empty list. It emits the same rows but
only 4,687 of 4,702 fixed bytes match. The evidence keeps all fifteen
differences visible. The control shares the new writer's operand
descriptions, unwind data and helper digests. Its object digest,
comparison and control flow appear under `control` in [records.json](records.json).

[The control-flow check](branches.py) decodes both complete bodies. It
rejects changed instruction starts, a new branch difference, unexpected
register use, an extra stack-slot write or a different landing pad.

1. At +0xec the writer loads R15 from the slot at RSP. At +0x763
   RBP takes the arrival count. At +0x78f the opening bracket is
   stored. After incrementing RSI the function stores the new length
   through R15 at +0x796. These loads and the length store dominate
   the empty-list decision at +0x79d.
2. On zero items, #115 and the new size writer jump to the capacity check at +0x8cf with
   R15 and RSI still live. The control jumps to +0x8c7. It reloads
   the vector into RBX and its length into RSI. Nonempty paths in both
   programs reach the reloads, from +0x8c1 or +0xb25.
3. The difference in branch displacement accounts for one byte.
   The register choice RBX versus R15 at +0x8c7, +0x8cb, +0x8cf,
   +0x8d8, +0x8e3, +0x12fc and +0x1304 accounts for the other
   fourteen. The check leaves each of these bytes visible.
4. Both paths test capacity. When full, both pass the same growth
   arguments to the reserve call at +0x12ff, reload the length and
   return to +0x8d8. The normal path writes one closing bracket and
   stores the incremented length. At the join, RBX is replaced at
   +0x8e7 and R15 is replaced at +0x93d or restored at +0x9c5 before
   first use. The reserve unwind path first replaces RBX at +0x13cc
   and reaches the unwind call at +0x13e9 without reading R15.

This is a conditional local argument. It assumes the System V callee-save
contract, valid nonoverlapping vector and stack storage, no hidden
mutation of the pointer slot, and preservation of contents and length
on successful reserve. The graph checks direct register and stack
effects. They cannot rule out an alias passed through arbitrary code or
prove whole-program behavior.

## Validation and limits

[The graph traversal](verify_counts.py) and [sweep checks](verify_pruned.py)
resolve the actual callers and symbols in each link, validate object
and linked placements, then check the target placement including
frame and exception data. The size link includes 19 other functions.
The sweep link includes 22, including the original request writer
at 0x25ebdb0. Some helpers are shared. The file accessor and flush
remain outside the comparisons, with respective local/target extents
301/354 and 325/346 in the size link, 340/354 and 328/346 in the
sweep link. Deep sort is 1,590/1,955 and the sweep tree iterator
438/470. The source organization, full clock and I/O behavior and
whole-node correspondence remain open.

| Run | Observed rows | Boundary rows | Output bytes | Inner short-write limits | Whole-frame limits |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Size log](offline.log) | 321 | 42 | 440,274 | 799 | 871 |
| [Expiry log](expiry.log) | 383 | 75 | 271,054 | 1,219 | 565 |

The [size observer](../RE-008-i3926-mempool-size-record/observe.py)
regenerates the 321 consensus checkpoints with an empty request book
at each step. The [request observer](../RE-008-i3926-request-range-reports/observe.py)
exercises the public request book. The 383 rows include 126 requests
and 257 sweeps. In both builds, stock Serde and the new line writers
agree byte for byte with the independent expected records. The
[size](direct.rs) and [expiry](expiry_check.rs) tests interrupt
each complete compact frame at every byte of three inputs and
check failures in the timestamp and list fields. [Mutation tests](../../../tests/test_clocked_counts_115.py)
alter every object byte, operand properties and exception ranges.
They also change shared instructions on both sides of the reload
comparison to test the graph assumptions.

## Reproduction

Use Linux x86-64, Rust 1.95.0 with LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and the pinned offline dependencies.
Run from the repository root.

```sh
p=research/work-items/RE-008-i3926-clocked-counts
export GIT_CONFIG_GLOBAL=/dev/null CARGO_NET_OFFLINE=true
sha256sum --quiet -c "$p/inputs.sha256"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B -u "$p/build.py" --repeat --controls
python3 -B -u "$p/expiry.py" --repeat --controls
python3 -B tools/run_tests.py tests --only test_clocked_counts_115.py test_mempool_size_record_115.py test_request_range_reports_115.py
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

Add `--write` to a compiler command with both flags to regenerate
its objects and comparison. [Input hashes](inputs.sha256) bind
the observer and formatter sources, earlier objects, dependencies
and tools used at this base.
