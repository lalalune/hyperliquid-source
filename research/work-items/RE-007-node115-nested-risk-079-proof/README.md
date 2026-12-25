# RE-007 #3916 · Leverage quantity reports into the #115 event map

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Packet base `35e1f98ed210f6f29a098700b47c42a10d8479a0`. Worker nested-risk-079.

## Question and change

Can independent references predict the recorder's 104 unequal bytes and
identify the cleanup protecting the map write reached by the leverage update?
This packet adds only this note, verify.py, offline.log and MANIFEST.sha256.
It supplies placement evidence for existing foundation row
`node115-fp-foundation-overflow-event-4524e40`. No new membership or gate.

The dependency-free child src/node115-risk-leverage-update/sink is a build
probe. Its quantity_alert increments ALERTS and obscures its arguments.
The l1/src/qtys/mod.rs operators pass 0 and Location::caller(). The existing
[caller placement](../RE-007-node115-part-risk-06-proof/README.md) already
covers the 851-byte update. For the actual receiver we reuse the separate
[registered Rust reconstruction](../RE-001-node115-overflow-event-identity/README.md)
from src/node115-overflow-event, compiled with rustc 1.95.0 and ThinLTO.
Its previous comparison checked destinations observed in the receiver.
Here we predict them before comparing receiver text.

## Observations

* Four calls in the FDE starting at 0x44831a0 reach the same RELATIVE
  slot 0x64e4ea8. The last EDI write clears it. RSI selects impl_ntl.rs
  line 26, mod.rs line 833 or impl_sz.rs line 9 twice. The receiver at
  0x4524e40 copies 16 bytes plus a 32-bit line, excluding the column.
  It zero extends DIL into EDX, passes the copy via RCX and the map at
  0x64fdb08 via RSI to 0x3cded00.
* The disjoint reset FDE at 0x4524c20 supplies 25 fields by shared
  symbol, including the lock, anonymous data, GOT slots and unwind resume.
  For each reset field solve S = P + signed displacement - A. Check all
  repeated solutions and the peer's 383 fixed bytes. The pinned object
  listing gives truncated symbol prefixes. Use kind plus prefix, requiring
  consistent values within this peer. Ignore the listing's destination
  columns and windows.json target_destinations.
* The remaining PLT32 at +0x63 uses the separately registered
  [map insert](../RE-001-node115-foundation-l1map-insert-inlined/README.md)
  FDE. Its two direct conversion calls reach the registered Vec and tree
  bodies at 0x3dd6300 and 0x3888780. Verify both body hashes. This
  corroborates the selected specialization without a global uniqueness claim.
* Compare signed little-endian S + A - P at the 26 compiler fields using
  the slot as S for GOTPCREL. All 104 raw differences resolve. All 265
  other bytes match directly. No masks or patched code. The 369-byte FDE
  has 83 decoded instructions and eight internal jumps to instruction starts.
* FDE 0x12aa518 points to LSDA 0x33df34. Only the insert call lies in the
  first protected interval. Landing 0x4524f7d saves RAX, attempts the same
  8-to-zero lock transition as normal return and on failure calls through
  the same slow unlock slot. Both routes reach resume at 0x4524f95.
  Slow unlock during cleanup has its own landing at 0x4524fab.

## Inference and limits

The shared symbol roles, event kind and Rust types follow the reconstruction.
The observed layout supports recording file and line under kind zero for
all four reports. The child counter cannot establish that behavior. The
insert probe in the original recorder packet measured 1187 versus 1177
bytes. We do not claim that probe matches or that helper implementations,
unwind actions, runtime concurrency or the whole ELF are equivalent.
Placement is conditional on this image and the peer assignments. Raw
object equality remains 265/369. No compilation or target execution here.

## Evidence

Change types: non-ui

Test results: On Boat Linux AMD64 at b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e
`make doctor` exited 0 (analysis ready, exact rebuild unavailable).
`make verify` timed out during packet verification then passed on retry
(16109 manifests, 125453 entries, 14 grandfathered rows). Boat advanced
before packet creation. The two source trees and recorder packet were
unchanged. Integration suite and hosted checks deferred.

Proof of change: Run from root on the packet revision. The archived output
contains the registered excerpt in hex, field predictions, helper evidence
and exception table. Each low-bit flip across the 369 text bytes fails.
Flipping the first landing's low bit reaches an aligned ret at 0x4524f7c,
so the initial alignment-only control was insufficient. The final check
requires the exception save leading to the release sequence.

```sh
p=research/work-items/RE-007-node115-nested-risk-079-proof
python3 "$p/verify.py" > work/079replay
cmp work/079replay "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```
