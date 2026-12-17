# RE-009 #3923 | Who destroys the remaining ABCI history entries during demotion?

Component abci. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 2f595b75da and the sibling [history entry cleanup](../RE-009-node115-abci-history-entry-cleanup/README.md)
packet. Static observations and a layout inference. No acceptance gate requested.

## Evidence

The [history pop_first](../RE-009-node115-abci-history-pop-first/README.md)
copy at ELF VA 0x2dd0070 calls 0x2373100 at 0x2dd0277 and 0x247c020 at
0x2dd0297. The former calls 0x24817d0 at 0x237336e and 0x237338a. It also
calls 0x24398e0 at 0x2373301 and 0x23733f1. See [compiled.json](compiled.json)
for call bytes, readbacks, hashes, complete masks and the two frame comparisons.

| Complete FDE | Model | Equal raw | Equal outside RELA | Four-byte field offsets |
|---|---|---:|---:|---|
| 0x24817d0..0x248184b | IntoIter drop | 99/123 | 99/99 | 17,66,77,105,113,119 |
| 0x24398e0..0x24399b8 | Entry drop | 195/216 | 192/192 | 27,51,167,198,206,212 |

Both full rustc STT_FUNCs qualify outside relocation fields (0 raw-equal,
2 qualified, 0 unmatched in this selection). This is compiler and alloc
dependency code. The existing node115-i3929-hse2-24817d0 window in
RE-002-node115-hashbrown-tree-drops-qualified retains the iterator credit.
Only 0x24398e0 is registered here. The Entry body is another instance of the same layout,
with a distinct landing-pad target. Its bytes alone cannot distinguish it.

* 0x24817d0 calls 0x2443690 until the returned pointer is null. 0x2481805
  through 0x248180d form base + 72 * index + 96, passed to 0x24398e0.
  On unwind it calls guard 0x24344c0. Both that guard and 0x247c020 call
  the same iterator and value drops, confirmed from their own builds.
* The 0x24398e0 landing pad calls 0x2428250 instead of 0x246e3a0 in the
  record copy. The compiler emits drop_in_place for the 20-byte-key map
  here. Its 139 bytes qualify (135/135), and its only call goes to
  0x2447f90. The outer and inner dying_next helpers each compare 906/906
  under two codegen units, distinguished by specialization hashes from
  the three-unit build. Different codegen settings preclude a single
  build closure claim. The initial tree callee 0x246e590 remains open
  as in the sibling packet.
* CIE, FDE and both complete 32-byte LSDAs match under the sibling
  verifier's address checks. This includes both landing pads. The actual
  personality code, allocator and panic handlers are outside this test.
  No jump tables or vtable loads occur in the two selected drops.

## Implementation and controls

[dropvar.rs](dropvar.rs) expands the sibling layout probe with collection
from BTreeMap into VecDeque. Names and application-level types remain
inferred. Rust 1.95.0 ThinLTO, no Cargo dependencies. Three CGUs emit the
iterator, its guard, the map and value drops together. The value symbol is
selected by the caller's relocation, avoiding a second 216-byte function
with a different instruction order. The prior guard and map comparisons
are corroborated without registering them again. The 64-byte value control
changes the iterator extent to 118 bytes. Opcode and displacement mutations
are detected separately. Two builds agree on selected symbol names, RELA
and bytes.

The Vec collection candidate for 0x2373100 is 706 bytes against 819. It
is excluded from these counts. Recover its error cleanup and reserve
inlining next. No execution or whole-component identity is implied.

## Reproduce

Run from repository root on Linux x86-64. The verifier calls
`rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Awarnings
-Ccodegen-units=3 -Clto=thin --emit=obj` and repeats with 2 units for
dying_next. [offline.log](offline.log) retains the command and results.

```sh
D=research/work-items/RE-009-node115-abci-history-iterator-cleanup
python3 -B "$D/verify.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
```
