# RE-002 · Signal-hook registration and Tokio maps

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF comparison. No execution of the captured binary or probes.

## Measured functions

The [image](linked-code.bin) concatenates 30 complete, disjoint FDEs.
17,864 of 19,090 raw bytes were equal before placement. All 19,090
are equal after placement with no masks. Ten new intervals add 7,883 bytes.
The 20 previously registered intervals cover 11,207 bytes and preserve
their original object hashes. [Per-function logs](offline.log) include
both results and the [link report](linked-comparison.json) records all
source sections, operand values, rejection controls and offsets.

[Eight aligned runs](linked-text.bin) include 19 earlier functions and
398 bytes of padding. Three useful contiguous spans are

* 0x5c67560..0x5c68510, ten functions including the signal handler,
  RandomState initialization and map cleanup.
* 0x5cdbf20..0x5cdf1b0, 23 functions beginning with the 3,700-byte
  registration routine and including a 3,410-byte tree routine.
  Joined to the [earlier prefix](../RE-002-node115-tokio-harness-link/),
  206,736 consecutive bytes beginning at 0x5caca20 match.
* 0x5ceff70..0x5cf1700, nine functions including both 1,552-byte and
  2,051-byte reserve routines. Their differing `hash_one` and control-byte
  references resolve to distinct compiler sections.

End addresses are exclusive ELF virtual addresses. The aligned images
overlap the body measurements. Earlier results, helpers, alias copies
and padding receive no additional credit.

## How addresses are chosen

The [enter-guard build](../RE-002-node115-tokio-enter-guard-link/) already
distinguishes signal-hook-registry 1.4.2 from 1.4.8 using the assertion and
three Location records in the first Tokio unit. This replay uses the
1.4.2 probe and Tokio 1.53.1 from the same locks. Source templates and
actual .eh_frame extents constrain code order. Only compiler relocation
fields are omitted in candidate screening. No measured displacement
supplies a destination.

* Two external 312-byte FDEs at 0x5c4e0c0 and 0x5c4e240 have five
  corresponding qword accesses apiece, to 0x64fff48 and 0x64fff50.
  The layout hypothesis advances one qword to the next aligned .bss
  object. This predicts the 88-byte GLOBAL_DATA at 0x64fff58. The
  handler, initializer and registration independently test that prediction.
* Of 86 aligned copies of the four-byte GLOBAL_INIT input in .data,
  only one fits between SHA-2 dispatch bytes at 0x64fe3f8..0x64fe3f9
  and the byte exchanged at 0x5c81270. The resulting 0x64fe3fc address
  matches both references from 0x5cdbf20. Capstone decodes the independent
  anchors from the starts of their owning FDEs.
* The empty map and Once callback table sit between signal-hook Location
  294:21 and std once.rs 159:50. The next four navigate.rs locations
  place two references of the handler. The second map immediately
  precedes the task key selected by four earlier guard functions.
  Neighbors in the compiler's Location sequence distinguish duplicated
  BTree and sharded-list records.
* The 16-byte constants are merged individually. One occurs three times
  at aligned offsets. Only one lies between the empty control bytes
  and the second unique SipHash constant. The short PoisonError string
  follows the Tokio interval message from line 352. Overlap with the
  earlier guard and timer data is rechecked.
* The panic counter in a disjoint sysroot method fixes the next
  RandomState TLS object. The initialized Tokio context has unique
  content. GNU as and rust-lld reproduce each GOTTPOFF relaxation
  using the authenticated TLS geometry and a displaced control.

Shifting each of 402 fields by eight changed 423 bytes. All 265
alternative placements for measured methods failed with 1,198 changed
positions. The independent [check](verify.py) rejects a bit flip at
each of the 19,090 byte positions and rechecks the entire prefix.
The helper at 0x5cdea10 originally lacked a separate placement for
NEXT_OWNED_TASKS_ID in this probe. The aligned run verifies and reuses
the [prior timer output](../RE-002-node115-tokio-timer-link/) for that
one body. This leaves its probe-specific placement open.

These comparisons establish selected function bytes and observed linkage.
They do not identify a unique vendor release, recover all table contents
or demonstrate whole-library or whole-node equivalence. The remaining
Tokio interval methods and external callees need separate comparisons.

## Offline replay

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7.
Complete the [enter-guard prerequisites](../RE-002-node115-tokio-enter-guard-link/README.md#offline-reproduction)
in two independent build directories, retaining the variables. Use
the bundled Rust, Tokio and signal-hook licensing references there.
Run once per target directory from the repository root.

```sh
p=research/work-items/RE-002-node115-signal-registration-link
git show e71dd376b1d38126b8a03d2f9667946e2cb9970a:research/byte-windows.json > "$d/current.json"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate" --signal "$cache/signal-hook-registry-1.4.8.crate" --early "$cache/signal-hook-registry-1.4.2.crate" --current "$d/current.json"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Wave 18 overlap check

Registering these placements blocked the Wave 18 REVM census. Both
`test_disjoint_from_registry_and_peers` and
`test_packet_verifies_manifest_and_forbid_unsafe` failed at 0x5c68390.
The scan excluded its own registry IDs but read those same two FDEs
(0x5c68390 and 0x5cefff0) from this report as independent ranges.
The scan now uses the repository's existing `own_placements` helper.
Only a pinned report with the same ID, bounds and body hash can identify
an existing placement. Changing any of those inputs retains the overlap.
