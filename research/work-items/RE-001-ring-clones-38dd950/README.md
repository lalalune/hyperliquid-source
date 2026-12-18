# RE-001 #3906 · Ring clone adapters and the 0x391ef70 optional string tree

Foundation, rust-core and rust-alloc dependencies. Static Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference def114e978. Can the nested member layout also explain the
publisher's flat branch? Which adapters implement the analogous copies
for template and optional string rows?

## Reproduce

From the root use fresh build names. [build.sh](build.sh) compiles
three Rust 1.95.0 probes against the sysroot and existing allocator shim.
Optimized ThinLTO, v0 names, overflow checks, eight codegen units for
members, four for templates and optional strings, two for the control.
The linker is true. No probe or captured program runs. [offline.log](offline.log)
records compiler, Python, pyelftools, binutils, source hashes and output.

```sh
p=research/work-items/RE-001-ring-clones-38dd950
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" rings-a
bash "$p/build.sh" rings-b
python3 -B "$p/census.py" work/rings-a work/rings-b
for pair in '457ddb0 457e2e4' '38dd950 38ddb75' '457fdc0 45802cf' '38ddff0 38de111' '38def90 38df0a3' '3d39b70 3d39c09' '458a730 458ac3b' '38df0b0 38df1bf' '391ef70 391f5b6'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append `--write` to the census command to regenerate the retained output.
Initial registration uses `python3 -B "$p/register.py"` and `make catalogue`.

## Observations

The three deque clones each have four calls to an ordinary fold and two
to a bounded fold. For each row the latter decrements a remaining count
and returns whether it reached zero. Both forms write through a base
pointer plus the scaled starting index and current index, increment the
initialized count and test for enumeration overflow. All reference the
same enumerate.rs Location at 0x646e110. The compiler symbols identify
the closures as map_fold and clone_try_fold under VecDeque::write_iter.

| New window | Exclusive ELF extent | FDE | Raw equal | Equal outside RELA |
|---|---|---|---:|---:|
| Template fold | 0x38dd950..0x38dda56 | 0x121f2ec | 227/262 | 226/226 |
| Template bounded | 0x38dda60..0x38ddb75 | 0x121f338 | 242/277 | 241/241 |
| Member fold | 0x38def90..0x38df0a3 | 0xe35200 | 253/275 | 251/251 |
| Member bounded | 0x38ddff0..0x38de111 | 0xe351cc | 268/289 | 265/265 |
| Optional bounded | 0x38df0b0..0x38df1bf | 0xe35234 | 251/271 | 251/251 |
| Optional subtree | 0x391ef70..0x391f5b6 | 0x1225e68 | 1482/1606 | 1478/1478 |

[template.rs](template.rs) follows the [template state model](../RE-005-i3912-indexmap-clones/harness/l/src/oracle_hip3.rs).
0x457ddb0 calls the ordinary adapter first at 0x457e086 and the bounded
adapter first at 0x457e147. Both clone the leading string, call 0x3917e70
on the 128-byte value at +24, then copy the 152-byte pair. The model
emits 870 bytes for the value clone versus 867. Its exact body remains open.

[member.rs](member.rs) reuses the [validator subtree layout](../RE-001-snapshot-clone-39221a0/).
The flat publisher call at 0x36cad86 reaches 0x457fdc0. Its ordinary
and bounded calls start at 0x4580076 and 0x4580134. Both use stride
104 and reference the same 0x391db10 tree clone and 0x4584350 deque
clone as the outer tree path. This connects both representations of
the member map with one 32-byte key and 72-byte value model.

[optional.rs](optional.rs) instantiates both containers. The selector
at 0x3d39b70 calls the tree at 0x3d39ba7 and the deque at 0x3d39bb3.
The latter reaches 0x38df0b0 at 0x458aa94 and 0x458aad1. In a 56-byte
pair the key is at +0, the value begins at +8, the optional allocation
at +24 and the final byte at +50. In the tree the same value occupies
48 bytes with the optional allocation at +16. The node stores a separate
byte key array at +540 and edges at +552. The model reads the last
byte and two prefix words before cloning the optional string. Neither
string content nor exact field meanings are inferred. The two-unit
control emits 1587 bytes for the subtree. Map destruction at 0x39386b0
emits 937 versus 200 bytes in the four-unit build.

## Comparison and limits

[bodies.bin](bodies.bin) retains the six complete unlinked STT_FUNC
bodies. [census.json](census.json) records raw targets, controls, misses,
decoded fields, caller sites, helper pairs, CFI and applicable LSDA. The
three full deque parents and the 256-byte ordinary adapter at 0x38df380
also match outside relocations. These four already have registry entries.

Two builds agree. Only 67 disjoint four-byte compiler fields with addend
-4 are excluded across the six new FDEs. Replay checks PC32 data including
assertions and relocated source paths, PLT32 call targets, GOTPCREL slots,
dynamic imports, all 18 adapter call sites, and both unmasked recursive
calls at 0x391efa7 and 0x391f10b. The object FDEs at 0x391ef70 and
0x458a730 have four extra trailing DW_CFA_nop bytes. Controls reject a
bit flip at every position, either length change and a one-byte shift.

Only the five core adapters and one alloc subtree are registered. No
helper, twin, first-party or gate credit. Remaining gaps include both
failed helper bodies, transitive cleanup, allocator identity, other data
and vtables, CIE placement, original crate boundaries and whole-ELF
identity. Next isolate the role cleanup in 0x3917e70 and test the
three-byte extent difference with a separate role definition.
