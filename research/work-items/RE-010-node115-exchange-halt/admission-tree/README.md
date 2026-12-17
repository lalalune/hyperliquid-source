# RE-010 #3920 · Can admitted resume rebalance the selected row alone?

DEX registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3a28c05b653df4731d29f2e145fd7b7135cdf90d.
The [joined dispatcher](../admission-resume/) previously simulated removal
with one bit. This replay deletes that callback. It follows the six
collection bodies and compares the resulting sets to the Rust caller in
src/node115-hip3-disabled-record/comparison/admission_resume.rs.

## Reproduce

Run from repository root with two fresh work names and parent offline
inputs. Only repository Rust executes. Python assertions required.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/admission-tree
for i in A B; do
  python3 -Bu "$q/check.py" resume-tree04$i >work/tree04$i.log || exit 1
  cmp "$q/offline.log" work/tree04$i.log || exit 1
  for f in "$q"/*.hex "$q"/*.json; do
    cmp "$f" "work/resume-tree04$i/${f##*/}" || exit 1
  done
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-hip3-disabled-record/Cargo.toml
~~~

## Evidence

[Offline log](offline.log) includes versions, flags, FDEs, target bytes,
executed paths in the static interpreter and case digests. ELF text file
offsets equal VA minus 0x1000. In the dispatcher at 0x2c47660..0x2c4d2e9,
0x2c4aa56 reaches 0x2bee530. The call at 0x2bee5b1 now enters 0x243fb20.
The hit at 0x243fbb8 reaches 0x1d5e4a0. Both leaf and internal hits
lead to 0x1d4c230, including predecessor removal at 0x1d5e572.
The static trace reaches merge 0x1cc9c80 and both sibling transfers
0x1cbc1b0 and 0x1cc3340. See [tracking](../resume-tracking/) and
[balance](../resume-balance/) for earlier rust-alloc body comparisons.

Each clearinghouse at stride 0x510 has root, height and count at
+0x4c8. Keys start at node +8, parent index and count at +0x60 and
+0x62, and child pointers at +0x68. Traverse both resulting trees in
order, checking counts, parent pointers, occupancy, ordering and sentinel
keys. The same 24 membership observations as the parent are now derived
from these traversals. Fixtures vary the coin capacity slack to label
six initial states. The 12 and 14 key cases each put five keys on one
side and the remainder after the separator on the other. The last two
states use a single leaf missing key zero and an empty set. Rust builds
the logical sets independently in [sets.rs](sets.rs).

The [initial failed assertion](initial-control.log) expected tree nodes
to be freed first. The 8-byte list allocated at 0x2c4792c is released at
0x2c4862f. All 576 admitted paths check that first release and final name
release. In 28 contractions the 104-byte right leaf and 200-byte parent
are freed between them. The left leaf becomes the root with parent zero.

## Implementation and comparison

Two builds agree on 1,152 records each for deployer byte 13, both permission
layouts, four names, two PDIs, three stake replies and four authorization
cases across the six states. 576 stop early, 384 fail stake, 156 remove
and 36 succeed on a miss. Forcing the unequal path at 0x243fb75 changes
156. Target stake calculation, destructor, allocation and imported memory
primitives remain hooks. This checks height zero and one only.

The [direct build](direct.json) emitted 566, 571 and 304 bytes. Taking
addresses of the character search probe, set wrapper and resume check
in the same harness restores the three earlier full extents together.
[Exposed build](exposed.json) lists compiler-only hex, labels, source
hash, offsets, destinations and full raw and placed results.

| Controller candidate | VA | Raw | Placed |
|---|---|---:|---:|
| Admission row | 0x2c66560 | 450/462 | 462/462 |
| Owned asset | 0x2c4faf0 | 455/467 | 467/467 |
| Resume check, existing interval | 0x2bee530 | 248/308 | 308/308 |

All 21 relocation corruptions fail. S+A-P uses the prior observed
[admission](../admission-row/), [resolver](../resume-pair/) and
[resume](../resume-dispatch/) bindings, including GOT slots and anonymous
data by role. No masks. These are conditional placements. In particular
the wrapper call is bound to the observed alloc destination. The wrapper
itself has no identity claim. No new dependency credit, independent
prediction, whole dispatcher match or gate. Next replace the synthetic
0x2c59480 reply for a bounded stake state and follow the resulting error.
