# Cursor payload cleanup and two compiler versions of the child

RE-010 / #3919, Linux x86-64 node 115, exchange, rust-core.
RE-010-i3919-exchange-ownership-niche-tail analyzes both variants.
RE-006-i3915-cursor-events compares the shared payload without adding
a window for it. Here a standalone build adapts Data from
RE-006-i3915-book-event-release/consumer.rs with the local allocator
from RE-001-i3906-nested-row32.

Both registered parents 0x5b0cb20 and 0x5b0f5c0 add eight at +0x150
and tail jump at +0x165. At 0x5b20e00, the two live variants reach
0x5b1e430 with either the original address or that address plus eight.
The corresponding optional row capacities lie at +168 and +176.
Both releases use slot 0x64df4a0. The exceptional exit resumes at
0x63f0a50. Changing four words per row to two changes only the shift
counts at +115 and +183 on the normal and exceptional paths.

The object directly references a 196-byte Node destructor. Its extent
does not match the 297-byte target child. A separate ThinLTO copy
matches the child outside eleven fields. Its recursive edges resolve
back to the child at +96 and +208. This is evidence for the child
layout only. It cannot establish the final linker binding. Neither
the already registered child nor either parent receives credit.

Only the 200-byte payload counts, 183 raw and 180/180 outside the
five compiler fields. Mutation checks cover all 200 positions.
Run at repository root with Rust 1.95.0, x86-64 Linux target, Capstone
and the pinned inputs.

    python3 research/work-items/RE-010-i3919-cursor-payload/verify.py
    PYTHONPATH=tests python3 -m unittest test_cursor_payload_115
