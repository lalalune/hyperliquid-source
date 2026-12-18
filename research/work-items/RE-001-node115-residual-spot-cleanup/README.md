# RE-001 #3929 Spot payload cleanup with 648-byte entries

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does the spot path have the same aggregate destructor as the 632-byte
entry path after changing the contained element size?

## Evidence

The system spot order FDE at 0x2bedf20 calls 0x2c89630 at 0x2bee38d
and 0x2bee4b0. See RE-006-node115-orderbook-spot-system-order-match and
the payload drops in RE-010-node115-order-waiting-statuses. The second
placement at 0x2ddcbf0 has calls at 0x2d1e7f7 from 0x2d1d880 and
0x2d22590 from 0x2d21c80. All four sites are decoded from their FDE starts.

Both bodies iterate in 0x288-byte steps and call 0x23023a0 for each
entry. That target is independently compared as the 648-byte spot record
in RE-010-i3919-exchange-entry-drop. Both also call 0x24432e0 twice
and reference 0x64df4a0 five times. See RE-002-node115-wave20-mono-link
for the BTreeMap iterator. Attribute the compiler drop glue to rust-core
in exchange following the entry-drop packet. The observation supports a
shared payload layout. The underlying application type remains inferred.

| Complete FDE | Raw | Outside fields | Interpretation |
|---|---:|---:|---|
| 0x2c89630..0x2c89878 | 552/584 | 552/552 | spot aggregate |
| 0x2ddcbf0..0x2ddce38 | 552/584 | 552/552 | same destructor, second placement |

## Controls and limits

Reuse the independent MIT RE-012-i3927-node-runtime-first-party-logic-wave11
harness with the opaque element increased from 79 to 81 u64 words.
The old 632-byte target 0x2c85af0 rejects the new probe at +59 and +79.
One unlinked STT_FUNC body is retained once in bodies.bin. The two
placements share every destination. They are one implementation for
coverage reasoning. Three PLT32 and five GOTPCREL operands all have
width four and addend -4. Applying S+A-P with observed destinations gives
each unique full body. This does not predict the linked addresses.
comparison.json records targets, symbols, raw bytes, relocation offsets,
caller sites and normalized unwind. There is no LSDA. Each bit-zero
mutation fails stable comparison or destination equality. Reducing the
frame range by one is rejected.

The probe's no-inline element destructor is a stand-in. No claims for
its contents, the imported allocator, exact payload fields, other callers,
the enclosing exchange routines, or global data, vtable or unwind closure.
Next trace both callers of the second placement back to their entry owners.

## Replay

From repository root on Linux x86-64 with Python 3, Capstone, pyelftools,
and Rust 1.95.0, offline locked release ThinLTO, overflow checks, 16
codegen units and jemallocator. Only independent tests execute.

    set -eo pipefail
    p=research/work-items/RE-001-node115-residual-spot-cleanup
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh" work/drop-left
    bash "$p/build.sh" work/drop-right
    python3 "$p/check.py" work/drop-left work/drop-right |diff -u "$p/offline.log" -
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Append --register to check.py and run make catalogue for initial registration.
