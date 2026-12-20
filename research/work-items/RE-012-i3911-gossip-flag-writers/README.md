# RE-012 #3911 | The greeting and ABCI transfer flags

Target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF VAs with exclusive ends. The target is read as data.
Only local Rust programs execute, on synthetic inputs and files.

## Three formerly unequal functions

The [gossip transfer comparison](../RE-012-i3911-gossip-transfer-reports/)
matched four lines and left three functions one byte short. Each scalar
boolean compiled to a whole-byte test. The reference uses an immediate
mask of one. The difference also moves later operands, branch targets
and unwind entries.

| Event | Clock | Writer | Prior | New | Raw equal | Fixed equal | Fields | Exception sites |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| successfully sent abci_state | 0x2d4de70 | 0x25ef140..0x25ef615 | 1236 | 1237 | 1135 | 1129 | 27 | 8 |
| got tcp greeting | 0x2d4d0b0 | 0x25f6ee0..0x25f7347 | 1126 | 1127 | 1030 | 1027 | 25 | 7 |
| could not send abci_state | 0x2d4d9d0 | 0x25ecc10..0x25ed1b9 | 1448 | 1449 | 1330 | 1325 | 31 | 9 |

[flag.rs](flag.rs) keeps the copied field as a one-element array of
Rust booleans until its serializer projects the scalar. It occupies
one byte with alignment one. Only `bool` constructs the wrapper.
The output is a JSON boolean. This models the copy before the comma
and later test without introducing invalid Rust booleans, unsafe code,
padding, assembly, patched IR or target bytes. It is one working
representation. The original source-level type remains unknown.

[build.py](build.py) reuses the MIT transfer program, changing only the
six field type occurrences in a temporary source copy. It retains the
previous two-stage inlining procedure, compiler flags and licensed
offline libraries. The array and scalar versions use the same Serde
methods. The scalar control recreates the previous comparison including
each rejected extent. This isolates the representation change. A
separate stock Serde build checks the ordinary output. The report and
comparison sources are written before the target is opened.

At 0x25ef2c0 and 0x25ecd90 the operation is `test r13b, 1`. At
0x25f70bd it is `test bpl, 1`. Each selects `true` at 0x459fd8
or `false` at 0x5f144d and obtains the length by XOR with five.
For canonical 0 and 1 the lengths are five and four. A bit test
alone does not validate arbitrary input bytes.

## Following the listener field

The [decoder investigation](../RE-012-node115-gossip-tcp-greeting/)
locates `send_abci` in the first byte and the separate broadcast group
in the second. [flow.py](flow.py) checks the decoder load at 0x2ce15cc,
the limit of two and the error branch. In both listener frames the
low bit is stored at owner +0x2206. The greeting reads this byte and
writes record +20. A later reload reaches a one-byte stack temporary.
The selected direct path from its store to the reload has 166 decoded
instructions in each listener.

| Listener | Greeting store | Stack displacement | Normalized at owner +0x2f0 | Success store | Failure store |
| --- | --- | --- | --- | --- | --- |
| 0x2accee0 | 0x2acd84c | +0x27 | 0x2ace609 | 0x2acf00e | 0x2aceeb6 |
| 0x2ad0db0 | 0x2ad1746 | +0x26 | 0x2ad2627 | 0x2ad2fe1 | 0x2ad2e8c |

For each producer the checker reads the register setup for eight
`memcpy` calls through 0x64df508. It propagates the marked byte,
including a split into two copies. The first input starts at owner
+0x190. Its marked byte is at relative +0x160. The next two transfers
use offset +0x10e0 and place it at owner +0x2188. Three moves use
+0x160 again and the last two use +0x1d0, reaching owner +0x1278.
The success and error paths load this position into R13D and R12D
respectively and store the low byte at record +20 and +28. The latter
record also contains the owned error string.

[records.json](records.json) includes every copy site, region, size,
selected displacement and destination, plus six producer slices.
These are conditional traces. They assume the direct branches in the
slices, the observed copy import, normal call returns, preserved
callee-saved registers and no untracked alias or concurrent write.
The check follows explicit loads and stores, and stops at the copy
destination before separately checking each result path. It does
not determine every future state, scheduling decision or path through
the indirect dispatch.

## Evidence and controls

[verify_flags.py](verify_flags.py) replays the original unequal rows
as negative controls. It checks both the clocked and fixed-time
entry points in the new link. The test and retained programs produce
the same 29 function comparisons, including the 26 unchanged ones
(16,181 bytes, 364 fields and 90 exception sites across all 29).
Only the [three new writer windows](../../byte-windows/transport-gossip-flag-writers.json)
count here under foundation, following the generic line writer
allocation. Together these add 3,813 bytes, 3,481 outside displacement
fields. The earlier evidence and figures for other bodies are preserved.

[bodies.bin](bodies.bin) contains unplaced compiler sections. Only
the recorded four-byte PC32, PLT32 and GOTPCREL fields with addend
−4 and zero initial content are resolved. Both the local placement
and the reference placement must be exact. Check the label and
boolean literals, imported symbols, real call destinations and object
bindings, FDE extent, CIE, call-frame instructions and exception table.
The existing rules allow call-frame padding and source path prefix
differences. An equal extent alone cannot pass.

The [driver](driver.rs) uses the actual net-utils decoder and the
node-runtime connection logger. For every possible first byte and
both groups the program accepts the four canonical prefixes and
checks all 508 boolean errors. Those four messages over 256 addresses
give 1,024 lines across the two hourly files at a UTC day boundary.
Their 74,824 bytes agree with the [independent oracle](runtime_greetings.py)
and both compiled greeting writers. The previous 14,336 event lines
(1,469,052 bytes), 637 output limits and seven wall-clock writers also
pass. No external listener runs. The tests leave original source
identity, unseen paths, network delivery and complete gates open.

## Blocked comparison and repair

On base `36e03360331378a74835b0d7ed5cb7f43b072156`,
[the unwind reader](../../../tools/unwind_compare_115.py) evaluated
hexadecimal formatting on a missing personality slot before its guard
ran. The linked comparison stopped at 0x2774670, the 230-byte number
serializer shared by the success and failure reports. Five of eight
unwind tests raised `TypeError`. Guarding the diagnostic with the same
presence test as the following lookup restores ordinary frames. A
present slot must still resolve, and the existing missing-relocation
control remains active.

The [frame extent tests](../../../tests/test_fde_extents.py) also passed
mutable fixtures into the immutable ELF reader. Seven errors and seven
failures prevented validation of the same frame ranges and pointers.
Freezing each finished fixture at the reader boundary restores those
controls, including the intended diagnostics after corruptions.
No parser type requirement, assertion or reference record changed.
[The before and after results](frame-checks.log) cover all 37 tests.
The new tests also exercise real frames with and without a
personality, changes to the listener loads, masks and copies, all
single-byte low-bit mutations, length changes and all six attributes
of every displacement.

## Reproduce

From the root with the pinned artifacts, Linux x86-64, Rust 1.95.0,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. See the full
[offline build output](offline.log). Test durations can vary.

```sh
d=research/work-items/RE-012-i3911-gossip-flag-writers
export CARGO_NET_OFFLINE=true COLUMNS=120 LINES=36 TERM=dumb
sha256sum --quiet -c "$d/inputs.sha256"
(cd "$d" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B -u "$d/build.py" --repeat --controls
PYTHONPATH=tools:tests python3 -B -m unittest -v test_unwind_comparison_115
PYTHONPATH=tools:tests python3 -B -m unittest -v test_fde_extents
python3 -B tools/run_tests.py tests --only test_gossip_flag_writers_115.py test_gossip_transfer_reports_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --message-format=short --test gossip_disconnect
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --message-format=short --test tcp_greeting four_prefixes_and_the_u32_tag_budget
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --message-format=short --test tcp_greeting errors_preserve_field_names_and_decode_order
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

The build runs entirely offline and uses the existing locked sources.
Add `--write` only to regenerate the evidence, then update its digests.
No change to acceptance gates.
