# RE-001 / #3906 — inclusive prefix of an L1Map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision 77930118e6. The mapped inventory lists three bracketed
FDEs from 0x2dbd590 to 0x2dbdb1d. Can one generic range implementation
explain all three? One full relocation-qualified match and two negative
results. No gate change.

## Reproduce

Run at the repository root on Linux x86-64 with rustc 1.95.0, GNU binutils,
Python, pyelftools and capstone. Versions are in offline.log. Use fresh
build directories. All inspection is static.

```sh
p=research/work-items/RE-001-foundation-range-2dbda10
bash "$p/build.sh" work/prefix1
bash "$p/build.sh" work/prefix2
python3 "$p/census.py" work/prefix1 work/prefix2
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
for pair in '0x2be839d 0x2be83fa' '0x2dbd7c0 0x2dbdb1d' '0x24c4480 0x24c4613'; do
  set -- $pair
  objdump -d -Mintel --start-address="$1" --stop-address="$2" artifacts/node/115/hl-node
done
```

To regenerate, use `--write` after the arguments of census.py then
register.py and run `make catalogue`. Registration uses the repository
census registrar and routes the one comparison to fp-foundation.
probe.rs specializes the MIT range code in
RE-006-node115-priority-range/crate/mymap.rs with three exported roots.
It builds against std only. The registrar and comparison adapt
RE-001-foundation-entry-2dba5e0 and the rel32 scan uses the MIT
RE-008-node115-l1map-entry-layouts verifier.

## Evidence

ELF VAs. The enclosing FDE starts at 0x2bdf8f0. At 0x2be83ae and
0x2be83b3 the caller sets tags 1 and 2 around a 20-byte key and calls
0x2dbd7c0. At 0x2be83cd..0x2be83f5 it supplies the same 20 bytes alone
to 0x2dbda10. Both receive the map from rbx. The second callee has the
following observed branches.

* At 0x2dbda25 the minimum signed qword selects tree storage. A null
  root clears two optional edge pointers. A present root passes the
  copied 20 bytes to 0x1d66bc0. The return tag is 2.
* For the deque, 0x2dbda64 calls 0x24c4480. It also serves as the
  partition at 0x2dbd8e1 and 0x2dbd955 in the adjacent general range.
  The helper compares 20 bytes via memcmp at 0x24c44c1 and branches on
  strictly greater at 0x24c44c9. At 0x24c45ee the final memcmp result feeds setle at
  0x24c45f8. The addition at 0x24c45fe therefore includes equality.
  At 0x2dbda6d a partition past length takes the slice failure path.
  Zero, contiguous and wrapped spans meet at 0x2dbdac1. The three
  scale-by-five then shift-by-four sequences imply an 80-byte row.
  Tag 1 precedes four iterator pointers.

Interpretation in probe.rs is `..=key` with a [u8; 20] key and a
seven-word value representative. The tag and row widths constrain the
layout. The precise value type and original source names are unresolved.

## Implementation and comparison

The complete .text FDE [0x2dbda10, 0x2dbdb1d) and post-ThinLTO
STT_FUNC prefix have 269 bytes. Both fresh builds agree. 253 bytes
are raw equal, 253/253 match outside object relocation fields. CIE and
CFI agree (exclude only CIE distance and initial PC).
No LSDA in the target. See census.json for offsets and hashes and
offline.log for original records and caller bytes. Every shortened
or extended control and all 269 one-byte low-bit corruptions fail.

All four RELA fields have width four and addend -4. Check the observed
destinations on replay, without patching the source.

| Offset | Kind | Target |
| --- | --- | --- |
| +0x40 | PLT32 | 0x1d66bc0 tree edge search |
| +0x55 | PLT32 | 0x24c4480 deque partition |
| +0xfe | PC32 | 0x644f690 Location, RELATIVE to 0x44d3f6, core/src/slice/index.rs 1020:51 |
| +0x109 | GOTPCREL | 0x64df570 RELATIVE to FDE 0x16817e0, slice failure candidate |

## Results and limitations

Of three targeted FDEs, zero whole raw matches, one relocation-qualified,
two unequal extents. The priority bounds at 0x2dbd590 compile to 547
versus 554 bytes. The pair at 0x2dbd7c0 compiles to 563 versus 577.
Both differ already in the bound checks and tag stores. Neither is
registered. The prefix tree helper agrees in length alone (647 bytes).
The deque helper differs (450 versus 403). Callee identity, linked
placement, all other code, data and vtables remain open. Next compare
the decision order for excluded endpoints in the two general ranges.
