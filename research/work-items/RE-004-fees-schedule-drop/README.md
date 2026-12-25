# RE-004 #3913 · FeeSchedule and referrer cleanup in the FeeTracker JSON reader

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static offline comparison. Three fees windows covering 1,464 bytes, 1,165 attributed to rust-alloc.
No gate changes.

## Observations

The 299-byte .text range has FDE 0x127badc. Direct calls come from
0x3f3c171, 0x40a39fa and six sites in 0x40ebcb0 listed in
[offline.log](offline.log). The release sequence is diagnostic.

| Owner offset | Observed operation | Inferred field |
|---|---|---|
| 0 | Multiply nonzero capacity by 48 at 0x3f3b5d8..0x3f3b5e0 | VIP tiers |
| 24 | Multiply by 16 at 0x3f3b5f5 | Maker tiers |
| 72 | Negate the first word, test overflow, release 32-byte rows on the compact path or drain via 0x3905690 | Extra destination fractions |
| 48 | Multiply by 16 at 0x3f3b6a0 or 0x3f3b6d7 during unwinding | Staking discounts |

The overflow case is the high bit alone. A zero compact capacity skips
release. The tree loop calls 0x3905690 at 0x3f3b686 until the returned
first word is zero. Cleanup after a throwing call releases the final
vector when allocated, then resumes unwinding. The LSDA at 0x314b68
covers offsets [0xc0, 0xcb) with landing pad +0xff and action zero.

The FeeTracker reader also calls 0x458fc90 at 0x40edfaa and 0x40efba6.
The referrer map entry at 0x3ccb770 calls the same destructor at
0x3ccb9a0. The first four words supply capacity, storage pointer, head
and length. The two spans of the ring have separate release loops with
calls at 0x458fe16 and 0x458ff56 to 0x3905a40. The unwind path calls
0x4535f30 on outstanding rows and the guard at 0x45300f0 on the remaining
span. The latter has a single indexed direct caller at 0x458ffb0.

| Specialization | FDE interval | Raw equal | RELA fields | Credit |
|---|---|---:|---:|---|
| FeeSchedule | 0x3f3b5c0..0x3f3b6eb | 267/299 | 8 | fees |
| VecDeque::drop | 0x458fc90..0x458ffc9 | 773/825 | 13 | rust-alloc |
| VecDeque Dropper | 0x45300f0..0x4530244 | 318/340 | 6 | rust-alloc |
| Referrer tuple | 0x4535f30..0x4535feb | 175/187 | 3 | excluded |

The [earlier action-dispatch recovery](../RE-010-i3924-action-dispatch-rebuild-referrer-drop/)
had an unmatched comparison for the row. This build places it and resolves
the direct calls from both deque bodies. The shared row and its two copies
at 0x3d5b5c0 and 0x3d950f0 remain outside this registration.

## Reconstruction and controls

[model.rs](model.rs) projects the fee schedule and referrer types from
the [typed state readers](../RE-001-node115-state-json-readers/harness/l/src/trackers.rs)
and the [referral model](../RE-004-node115-set-referrer/src/lib.rs).
Names and non-owning scalar types remain hypotheses. Rust generates
drop glue for the two vectors, the deque/tree enum and the last vector.
The consuming map operations and second drop specialization provide
compilation context. No handwritten cleanup or target bytes enter the build.

Two rustc 1.95.0 ThinLTO builds with eight codegen units and import limit
65 give identical post-LTO bodies. Of the 299 FeeSchedule bytes, 267 agree before placement. The remaining
32 are exactly eight four-byte RELA fields with addend -4. Applying S+A-P
reproduces every byte. Five GOTPCREL fields bind to 0x64df4a0, RELATIVE
to 0x635de30. One PLT32 field binds to 0x3905690 and two to 0x63f0a50,
whose slot 0x64ee178 names _Unwind_Resume. For the deque family the
additional bindings are the row, guard, date tree helper and 0x64df4c0
for panic_in_cleanup, RELATIVE to 0x1680cab. No text normalization.
The verifier compares the FDE program, CIE including personality binding
via 0x64efa28, and full emitted LSDA where present. For the deque alone the object
FDE has four extra trailing DW_CFA_nop bytes. Both raw FDEs are retained.
The row uses a CIE without an LSDA. [census.json](census.json) contains
the target and unwind bytes, symbols, controls and fields. [bodies.bin](bodies.bin)
contains the three registered unplaced object bodies.

Scanning indexed starts for the FeeSchedule extent and bytes outside the
fields finds two more copies at 0x3028a30 and 0x3d0c310. Both place with
the same destinations. Only the copy with the FeeTracker JSON edge is
registered. The four-unit control with default import limit gives 291 and 2,061
bytes for the schedule and deque. Tests
check the observed offsets and strides, then exercise both map variants
at 0, 1, 64 and 65 rows and a wrapped deque with 5+3 rows.
Across all four bodies the verifier rejects 13,208 one-bit mutations,
30 shifted destinations, eight shifted starts and ten unwind mutations.

## Replay

From the repository root, use the pinned Rust toolchain, Python 3.12,
Capstone and pyelftools. Only reconstructed unit tests execute.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-schedule-drop
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `census.py --write` to regenerate the census and body.
`python3 -B "$p/register.py"` applies the existing census registrar
and routes its output to the fees shard. Follow with `make catalogue`.
The wrapper follows [the foundation registration](../RE-001-foundation-insert-2dc8e90/register.py).

## Gaps

0x3905690 and 0x3905a40 have existing rust-alloc registrations. Both
938-byte dying_next bodies here have 769 differences outside their own
reference fields. Neither earns credit here. The allocator body, transitive linkage, other
callers, complete layout, parent reader, component denominator and
whole-ELF identity remain open.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-9): build_delta in census.py now tags a window rust-core when its recorded symbol is core::ptr::drop_in_place glue (registry rule, RE-002-node115-alloc-owner-corrections-4), otherwise as before; the registry shard was retagged to match. census.json and bodies.bin are unchanged; census.py main was not rerun.
