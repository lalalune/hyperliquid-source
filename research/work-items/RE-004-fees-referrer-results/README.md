# RE-004 #3913 Referrer result cleanup

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 7654decf3e with the pending schedule scan and referrer bulk work.
Three previously open [fees inventory](../RE-004-node115-fees-owner-inventory/)
extents. Allocation to rust-core is conservative because these are
specializations of drop glue for Result. No first-party or full gate claim.

## Observed ELF virtual addresses

| Complete FDE | Indexed caller and direct sites | Inferred success value and error type | Raw equal | Placed |
|---|---|---|---:|---:|
| [0x3f1de30,0x3f1df66) | 0x4053e80 at 0x4055359, 0x405536e, 0x405539a, 0x40553af | ReferrerState, JSON | 283 | 310 |
| [0x3f26150,0x3f26286) | 0x3f59090 at 0x3f59554, 0x3f59566 | (User, ReferrerState), JSON | 283 | 310 |
| [0x300b4a0,0x300b5bb) | 0x320d590 at 0x320e3b0, 0x320e3bf, 0x320e3d1 | (User, ReferrerState), MessagePack | 265 | 283 |

The caller evidence comes from the [JSON structure](../RE-001-node115-foundation-p07-json-second-band/),
[sequence reader](../RE-010-alt-trading-state-json-trackers-and-value/) and
[MessagePack tuple](../RE-008-alt-top-state-trackers/). The first JSON
body tests the capacity word at +0, the second at +24. The latter matches
the 20-byte key followed by padding and an 80-byte value. Swapping the
compiled bodies and placing the same destinations fails in both directions
at 19 bytes. Each has exactly one indexed candidate of matching extent
outside compiler fields. No duplicate or caller credit.

At 0x300b4a7 the third body loads +24. On the error arm it reads the byte
at +32, checks the upper bound 6 and dispatches through the seven signed
relative entries at 0x656aa8. The object table contains seven PC32 fields.
With the compiled section symbol at 0x300b4a0 the replay recovers all 28
bytes. Tags 0 and 1 select +49, 2 through 4 select +275, and 5 and 6
select +184. The first group passes the address at +40 to 0x3025e80.
The JSON errors instead reach 0x3f38b20 with the loaded IO error word.

## Reconstruction and controls

[roots.rs](roots.rs) specializes the [schedule model](../RE-004-fees-schedule-drop/)
using the locked [token writer harness](../RE-004-node115-token-info-writers/harness/).
The inferred types are layout models. Field names, source expressions and
the complete outer decoder behavior remain unknown. Two independent builds
of each profile use rustc 1.95.0, overflow checks, 16 codegen units,
ThinLTO and import limit 100. Retaining the std::io::Error drop function
pointer in the rmp profile preserves its by-address ABI. Without it,
the specialized IO drop takes the word by value. The cross-profile controls
differ at offsets 50 and 51 in MessagePack and 194 in the unkeyed JSON
body. The two IO helpers also place in their respective builds, 186/206
and 189/209 raw, and were already registered.

[census.json](census.json) retains FDEs, full source and target bytes,
relocation records and negative comparisons. [bodies.bin](bodies.bin)
holds only unplaced object bytes for the three results. All 19 four-byte
code fields use S + A - P. The checks bind the sdallocx slot 0x64df4a0,
the unwind PLT and dynamic import, IO helpers, tree step and jump table.
There are no vtable operands. CIEs and CFI agree after resolving pointers,
with four extra terminal DW_CFA_nop bytes only on the IO helper objects.
The JSON and IO cleanup tables agree. The MessagePack function has no
LSDA. Adjacent starts, changed bindings, displaced table entries and
7,224 one-bit target changes fail. The Rust tests cover empty and populated
rings, 64/65 rows, larger trees and malformed inputs.

The call to 0x3905a40 binds the chrono B-tree dying_next symbol. Its
938-byte body differs in 769 bytes outside relocations in both profiles.
The [bulk cleanup build](../RE-004-fees-referrer-bulk/) places this
helper separately. No claim of a single matching link, unwind closure
outside the checked bodies, transitive allocator identity or complete
component denominator. Next isolate which callers change block ordering
in the tree step. No captured code ran.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools
0.33, Capstone 5.0.7 and the locked offline dependencies available, run

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-referrer-results
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate with `python3 -B "$p/census.py" --write`. Register once via
`python3 -B "$p/register.py"`, stage the packet and run `make catalogue`.
