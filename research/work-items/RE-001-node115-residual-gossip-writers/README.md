# RE-001 #3929 — Gossip transfer and quorum event writers

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 8310eb9258. Three empty-attribution FDEs from
RE-001-node115-fde-residual-ledger-s3. Foundation, following the
clocked writer allocation in RE-008-node115-clocked-consensus-records.
Only the writer wrappers are included. No gate request.

## Observations

All addresses are ELF VAs in hex with exclusive ends. The callers are
the two listener bodies in RE-012-node115-gossip-stream-disconnect.
comparison.json records instructions from the literal load through the
call, the payload stores, target bytes, dynamic slots, raw differences
and calls from each JSON row.

| Writer | Call sites | Label VA and byte count | JSON row |
| --- | --- | --- | --- |
| 2d4cea0..2d4d0aa | 2aceab5, 2ad2abb | 605768, 25 | 25f65e0 |
| 2d4de70..2d4e07a | 2acf032, 2ad3005 | 605736, 28 | 25ef140 |
| 2d4ebd0..2d4edda | 2ad1d5a | 6055cf, 43 | 25ec3d0 |

0x2accee0 builds its records at rsp+0x2d0. 0x2ad0db0 uses rsp+0x2a0.
Both pass the address in RDX. The label slice occupies the first 16
bytes and the next store is four bytes. All three rows call 0x26a71c0
after 0x2506050 and 0x25bf330. The distinct tail stores and row calls
constrain which event each wrapper handles.

* "successfully sent evm kvs" stores a double at +24. Its row calls
  the f64 writer at 0x2774670.
* "successfully sent abci_state" also stores a byte at +20. Its row
  loads true and false at 0x459fd8 and 0x5f144d and calls 0x2774670.
* "closing gossip stream because no quorum yet" stores a word from
  RAX at +24. Its row calls the decimal encoder at 0x25fba40.

Each row calls the timed append at 0x14c37f0. See RE-008-node115-error-ip
for the Ip key and IPv4 serializer behind 0x26a71c0. This evidence supports
an IP, a flag in the second record and a numeric tail. Its precise units
and original source types are unresolved.

## Comparison and controls

The MIT probe appends extra.rs to the RE-008 clocked record harness.
Its inferred model takes one UTC sample, rotates the line writer, passes
the timestamp and owned 32-byte payload, conditionally flushes and returns
the sample. All three complete STT_FUNCs have identical unlinked code and
distinct row symbols. Each earns one comparison at a separate FDE. No
extra credit for alternative builds, the producers or the row helpers.

Two builds agree. Each writer matches 479/522 bytes raw and 478/478
outside eleven four-byte PLT32 or GOTPCREL fields with addend -4. None
is raw-equal. bodies.bin contains unplaced object bytes. The verifier
checks the roles, RIP operands, relative slots and _Unwind_Resume PLT,
then checks all bytes with the listed destinations. Changing the row to
either sibling passes masking and fails the destination check. A bit flip
at every byte, truncation and extension fail. Borrowing the payload gives
516 bytes. CIE checks omit the personality displacement. The FDE check
compares range, augmentation length and instructions without trailing
zero padding, excluding links, PC and LSDA pointer. LSDA bytes agree
over the compiler lengths. offline.log retains both comparisons.

## Reproduce

From repository root on Linux x86-64, rustc 1.95.0 (59807616e), LLVM
22.1.2, Python 3.12, Capstone 5 and pyelftools. The build reuses the
pinned RE-008 build commands, replacing its scratch path and running
this packet's verifier separately. Release ThinLTO, PIE, checked overflow,
eight final units and inline threshold 225. No captured code runs.

    set -eo pipefail
    p=research/work-items/RE-001-node115-residual-gossip-writers
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh" work/gossip-clock
    python3 "$p/check.py" work/gossip-clock | diff -u "$p/offline.log" -
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Append --register to the check.py command before make catalogue for
initial registration.

## Remaining gaps

The probe JSON rows measure 1280 vs 1037, 1472 vs 1237 and 1170 vs
1149 bytes. No transitive call, vtable, data, whole-ELF or runtime
claim. Next isolate the out-of-line f64 writer at 0x2774670 and the
NodeIp serialization boundary before comparing the row functions.
