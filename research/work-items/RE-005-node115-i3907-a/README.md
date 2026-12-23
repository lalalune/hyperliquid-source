# RE-005 #3907 · Envelope tag 2 and its 432-byte rows

Can the fork write tag 2 with concrete rows, preserving the exact prefix
and first failed growth request when the output vector runs out of room?

Linux x86-64 #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base 38e8d57f39b82ebf12b82f223dddc714f4fbc3de. Linked ELF VAs.
The supplied lalalune #3907 checklist remains valid for behavior and identity.
Its unmatched lead 0x542cc40 is stale. See the registered
[writer](../RE-005-node115-serialization-envelope12-vec/README.md).
The [slice reconstruction](../RE-005-node115-serialization-block-record-writers/README.md)
uses signature and block stand-ins. The base fork's forward::Envelope12::V2
takes a generic row. This MIT packet supplies a concrete implementation
using the existing fork including header and attachment codecs, and measures
the composed writer with allocation refusal. No new identity windows.

## Observations

The call at 0x582317a reaches [0x542cc40,0x542cfc0). Tag 2 passes the
pointer and count at +0x30/+0x38 through 0x542cd97 to
[0x4fb5fb0,0x4fb6130). See offline.log for raw call bytes. After the count,
0x4fb5fef multiplies by 0x1b0 and 0x4fb5ffb advances to +0x190.
0x4fb6019 writes that fixed field. The four 16-byte loads from +0x130
through +0x16f and address of +0x170 form the argument at 0x4fb6069.
0x4fb6086 passes the row base, then 0x4fb60a0 passes +0x178.
0x4fb60b0 advances by 432. Inspect with

    objdump -d -Mintel --start-address=0x4fb5fb0 --stop-address=0x4fb6130 artifacts/node/115/hl-node

## Interpretation and limits

The nested writers correspond to BlockSignature, BlockHeaderWire and
Vec<Attachment>. ClientWire would add a commit-proof option before the
attachments. No domain name or Rust ABI is inferred. The independent
row uses one fixed write. At capacity 70 only 39 bytes commit including
the cafe prefix, leaving 31 unused. The next request is 140 bytes.
An initial control using the fork's array Encode was indistinguishable
because u8 specializes array writes. The retained control explicitly
splits the field into octets.

Static interpretation via tools/x86_115.py reuses Builder, fixture helpers
and allowed callees from RE-005-i3907-wire-encoders-emulation-115 at the base.
The replay reads FDEs, dispatch and child instructions directly. It models
memcpy, returns null on allocator requests and stops at handle_error,
checking alignment 1 and requested size. The Rust sink reports this stop
as an error for inspection. No claim of recoverable target OOM. Output
comparison includes every committed byte and length, with unchanged target
capacity, pointer and trailing poison checked. No normalization. No node
execution. Only standard varints, quorum headers with empty votes, zero
to two rows, and preallocated buffers are covered. The capacity sweep
uses two rows and a 251-byte attachment. Successful reallocation, timeout
parents, other tags, decoder budgets and full identity remain open here.

## Evidence

Change types: non-ui
Test results: Python 3.12.3 and Rust 1.95.0, locked offline release fork,
two Cargo jobs, optimized edition 2024 probe with checked arithmetic and
panic abort. 666 exact comparisons including 656 growth refusals.
Proof of change: extra proof marker rejected in 494 cases and split fixed
write in 62. Across capacities 2 through 659 the first success is 658.
Runtime logs: [offline.log](offline.log) records selected raw prefixes,
full output hashes, requests, counts and control results. From root run

    P=research/work-items/RE-005-node115-i3907-a
    (cd "$P" && sha256sum -c MANIFEST.sha256)
    python3 -B "$P/replay.py" > work/i3907-a.log && diff -u "$P/offline.log" work/i3907-a.log

Initial make doctor found Rust 1.95.0 and no Ghidra. Initial make verify
verified artifacts and imports then stopped at the existing tools/elf_index.py
packet digest mismatch. No shared files or gate changes.
