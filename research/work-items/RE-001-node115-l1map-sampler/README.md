# RE-001 #3906 · Latency sampler map lookup and initialization

Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `d3234f7d78`. The [consensus caller](../RE-008-node115-consensus-identity-batch-27/)
left both map operations open. Can one key and value layout explain both
operations and the nested comparisons inside the tree?

## Evidence

The table covers three complete .text FDEs, in half-open ELF VAs.
[Records](census.json) pin symbols, hashes, object relocations, target
destinations, callers and unwind bytes. [Raw compiler bytes](bodies.bin)
contain each FUNC once, without link edits.

| ELF VA range | Method | E8 site | Raw equal | Equal outside fields |
| --- | --- | --- | ---: | ---: |
| 0x4da64e0..0x4da66d9 | Entry::or_insert_with | 0x57e7624 | 475/505 | 473/473 |
| 0x4dcca20..0x4dccbb2 | L1Map::entry | 0x57e75f4 | 374/402 | 370/370 |
| 0x4d38c10..0x4d38e67 | rust-alloc search_tree | 0x4dccb1c | 599/599 | 599/599 |

* The two calls in 0x57e73d0 use the same entry at rsp+0x88. At
  0x57e75f9..0x57e7617 the caller builds three references to the string
  at +0x60 and flags at +0xf and +0xe. The lazy method skips construction
  for tag 24 at entry +32. Otherwise 0x4da6529..0x4da654f passes the
  string pointer and length, mode 1 and 1.0 through 0x64e1020 to
  [0x1548bb0](../RE-001-node115-foundation-observer/). The first flag
  sets words +0 and +8 to 1 and 0x3fd0000000000000. The second sets
  byte +0x25c to one. These are independent writes. A quarter in an
  optional f64 and the observer's count scaling flag explain them.
  The constructor stores the factor at +0x218 and mode at +0x25d,
  clearing +0x25c and the first word at 0x1548e0a..0x1548e19.
* Tag 23 takes the vacant ring insertion. Occupied ring addressing uses
  stride 616 and displacement 8. The tree uses stride 608. The lookup
  at 0x4dcca56 tests the search result, promotes on any miss, including
  an empty ring, and retains a hit. This agrees with the integrated
  map's wide-row policy. In particular, manually exercising the vacant
  ring arm does not prove this caller reaches it.
* The [previous static reading](../RE-053-node115-ema-short-c22/)
  described a tagged scan at 0x4d38c10. The call at 0x4dccb1c now
  resolves to the compiled tree search symbol. The key byte is split
  at 10 and 18 (0x4d38c1d..0x4d38c48 and 0x4d38cde).
  A node has length at +0x1a2a, byte keys at +0x1a2c and child pointers
  at +0x1a38. The three paths compare outer variants, then inner
  variants when needed, then low tags at 0x4d38e01. The inferred
  Sample holds an 18-kind Input whose first variant wraps ten kinds.
  Five unit variants complete Sample. Their descriptive names follow
  the caller. The exact source declarations and inner names remain open.

## Implementation and controls

[sampler.rs](sampler.rs) imports [the base map](../../../src/node115-base/src/l1_map.rs)
unchanged. The [observer](observer.rs) models the constructor ABI and
selected fields only. Its opaque state does not implement reporting or
timekeeping. [jem.rs](jem.rs) adapts the MIT allocator boundary from
[the layout sweep](../RE-008-node115-l1map-entry-layouts/candidate.rs)
for compilation only. Tests run against the ordinary system allocator.
No captured binary or probe shared object runs.

The same Rust types are used in two build configurations. The lazy
method is taken by address in a single-CGU PIE object. Lookup and its
search come from saved ThinLTO objects in a 16-CGU cdylib build. Each
configuration is built twice in separate directories. Full FUNC bytes,
relocation records, reference names and unwind evidence agree. In the
flat control, the same count of unit input variants gives a 341-byte
tree search instead of 599. An exploratory build with the caller
packet's repr(u8) input gave 357 bytes. Neither receives credit.

Across the three disjoint bodies, 1,448/1,506 bytes agree raw and
1,442/1,442 outside sixteen four-byte PC32, PLT32 or GOTPCREL fields.
All addends are -4. The verifier checks each zero source field and
each resolved target address. It rejects one bit flip per byte
(including the fields), plus truncated and extended targets. Only the
907 map bytes count as first-party. The raw-equal tree helper carries
the rust-alloc tag. No twin, placement or acceptance gate credit.

The lazy and tree-search CIEs agree exactly. Lookup has a PC-relative
personality reference to 0x64efa28, RELATIVE to 0x5cad7b0. The other
CIE bytes agree. CFI programs agree after separating the FDE header,
initial PC and LSDA displacement. The lookup object has four extra
trailing DW_CFA_nop bytes. Its 28-byte exception table matches exactly.
The other two bodies have no LSDA. The verifier checks memcpy,
_Unwind_Resume, sdallocx and the [panic location](../RE-001-node115-loc-edge-4da66c7/).
Local panic source paths and coordinates differ from the target.

## Replay and limits

From the repository root on Linux x86-64 with Python 3.12, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0. [Offline log](offline.log)
includes exact compiler options, input hashes and six tests.

```sh
p=research/work-items/RE-001-node115-l1map-sampler
python3 "$p/census.py"
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To regenerate, run census.py and register.py with `--write` in that
order, then `make catalogue`. The registrar routes these three rows
to fp-foundation. No outside-lane body is registered.

The constructor, allocator, panic, personality, imports and caller
are bindings only. Ring and tree insertion helpers measure 288/286
and 3885/395 bytes (object/target). The lookup's collection and two
drops measure 426/452, 260/201 and 320/313. The ring search measures
933/933 and is outside this lane. No vtable, full data layout,
whole-ELF or runtime claim. Next check the nested input grouping
against the formatting dispatch in the caller's dependency chain.
