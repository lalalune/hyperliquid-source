# RE-010 #3914 — Retained tag 95 promotion in RawSignatureTracker

**Question.** When the occupied identifier update changes the predicate
from false to true, what is committed before either collection snapshot
can fail, and which key reaches the next handoff?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Main base bf0aa906413e5f939677e90712503e713629347f. MIT Rust, packet only.

## Scope and prior work

The supplied lalalune/hyperliquid-source #3914 checklist remains valid in
part. The repository ties that issue URL to l1-shared in
RE-010-i3914-agent-tracker-emulation-115, which already covers expiry and
approval. No independent live issue metadata was available offline.
RE-001-i3914-l1-shared-denominator/inventory.tsv lists 0x5378220 as
proved-uncompared. The catalogue lists src/node115-slice20-equal for
l1-shared and has no reference address seeds. The registry still leaves
identity false. RE-001-node115-raw-signature-tracker-owner ties this FDE
to Exchange +0x3d40. RE-010-node115-part-l1-shared-04-proof projects
inputs inside 0x5373ab0. Existing tracker::update_retained ends at the
boolean decision before replacement. This packet adds the state write,
ordered snapshot dispatch, fault edges and original-key handoff after it.

## Observations

The FDE index and replayed .eh_frame agree on [0x5378220,0x537aa59).
The two alternate searches call 0x57fa7e0 at 0x53787cd and 0x5378a1b.
Start interpretation at 0x5378a57 with RAX the returned occupied pair,
R13 the selected record. The low dword 0x86 enables the precheck.
Short (+32) or long (+0) insertion occurs even if already selected.
Only a false-to-true transition reaches 0x5378b27. The direct calls and
callee extents are in offline.log. readelf identifies slot 0x64df508 as memcpy.

* 0x5378b34 clones the query. After staging, 0x5378b7b copies 240 bytes
  into R13. The adjacent map header survives. 0x5378b90 stages the
  original query separately.
* 0x5378b9d and 0x5378c94 inspect successive 32-byte headers. Word zero
  equal to 2^63 selects tree handling. Zero count bypasses the helper
  even with a nonzero root. Nonzero count with null root exits to
  0x537a9a3 or 0x537a9b2, in that order. Otherwise root and height go
  to the width-specific helper. Queue helpers receive a header address.
* At 0x5378de3 the original tag is in R14, payload and long snapshot
  at RSP+0x770, short snapshot at +0x110 and +0x210. The clone and
  original are distinguished by a synthetic final-byte marker.

**Inference.** Promotion installs a clone before preparing both identifier
snapshots. A malformed second tree can reach its fault after the first
copy and the selection write. This describes state at the branch only.
No assertion about recovery, durability or unwind is implied.

## Offline proof and limits

From repository root on Boat, Python 3.12.3, GNU binutils 2.42,
rustc +1.95.0 (59807616e), two Cargo jobs maximum.

```sh
make doctor
make verify
grep '^0x5378220' work/index/node-115-fde.tsv
objdump -d -Mintel --start-address=0x5378220 --stop-address=0x537aa59 artifacts/node/115/hl-node | grep -E '57fa7e0|5373ab0'
readelf -rW artifacts/node/115/hl-node | grep 064df508
bash research/work-items/RE-010-node115-i3914-a/replay.sh
```

Doctor passed. Baseline verify reached verify_packets and failed the
existing tools/elf_index.py digest check. Replay builds the locked
offline crate and optimized Rust probe, compares every trace with
tools/x86_115.py static interpretation and checks the log and manifest.
No captured program runs. Rust additionally drives the existing occupied
queue lookup. Only the caller from 0x5378a57 through the branch at
0x5378ddd is compared. Stable pending state bypasses the old-value
drop at 0x5378b61 and 0x5378b64. No full window or registration claim.

882 cases cross three selection words including a dirty upper half,
two widths, three predicate schedules and seven headers per side.
The comparison includes callback order and inputs, all 272 record bytes,
64 identifier bytes and the ready output or exit class. Empty tree
height alone is canonicalized to zero because the empty path leaves it
unspecified. Helpers are synthetic contracts on both sides. Count-bit
toggles expose stale reads and include deliberately inconsistent headers.
The probe's opaque key bytes and logical Slot3 query are separate fixtures.
No key encoding, allocation, collection contents, actual vote policy,
unwind, subsequent result processing or restart behavior is established.
The log records 686 stops, 28 first faults, 24 second faults and 144 ready
outputs. Three separate interpreter-only mutations shorten the replacement,
read the wrong representation and read the wrong count. They change
196, 72 and 60 traces respectively. No target file is modified.
