# RE-009 #3910 · Cold initialization of persisted bytecode

On Linux x86-64 node #115 the four placed sections match **813/813 bytes**.
The [earlier registrations](previous.json) matched 731 raw bytes with
28 four-byte fields masked. The gain is 82 matching bytes with no new
extent, ownership transfer or standalone data window.

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6c8e49ef0dc774a5656a14251c907e4bd627f446`. The node and both Rust
executables were parsed as data. No captured program ran.

| Role | FDE start | Rust section | Unplaced equal | Prior equal | Placed equal | Compiler fields | Prior masks |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Outer forced callback | 0x4350040 | 5 | 487 | 487 | 547 | 16 | 16 |
| Hash initializer | 0x4350673 | 10 | 61 | 69 | 73 | 3 | 1 |
| Outer FnOnce shim | 0x43543a0 | 14 | 14 | 16 | 18 | 1 | 1 |
| Arc allocation cleanup | 0x4357b90 | 16 | 135 | 159 | 175 | 10 | 10 |

## How the operands were obtained

The [persisted decoder](../RE-009-i3910-default34/) reaches `0x435059c`
on its empty-code path. Prior work already described the callback and
its operands. This experiment is retrospective. It tests whether a
separate set of references suffices when all four bodies are unavailable.
The [forecast](forecast.py) uses only the two-CGU rustc 1.95.0
[object](../RE-009-i3910-default34/compiler.bin), other code, data,
dynamic relocations, earlier allocator records and FDE extents. Its
source hash is `538da447ab3ba64ed64ec75196aab5750a63b8e7cdd50592d6c7cd72f30e7d80`.

* The legacy constructor at `0x4325cd0` calls the 69-byte adapter.
  The adapter's first LEA yields a 40-byte table. Its +24 and +32
  RELATIVE entries identify the shim and 547-byte callback.
* Five calls in each of the block-vector and envelope clones
  (`0x3da0cd0`, `0x41f8060`) select one 73-byte helper. Both the
  legacy and delegation (`0x4325e80`) constructors call the same
  175-byte destructor. These joins use ten and two exterior calls.
* The two-CGU object emits a 74-byte setter immediately before the
  callback. Assuming this alignment and adjacency is preserved, one
  predecessor qualifies. Only one RELATIVE slot points at it. The
  companion shim, setter, Location, panic function and table agree
  with the Rust object. This reconstructs the nested table address
  even though the only direct LEA naming it is inside the holdout.
* Five log opcodes agree on an immutable Bytes table. The matched
  clone names that same table. The delegation constructor supplies
  the merged NUL address. The complete KECCAK_EMPTY literal occurs
  once, and six pairs of references from `0x4354cc0` select the same
  diagnostic and source Location. The file pointers resolve to the
  object strings. Only the leading NUL of object section 27 is used
  for STOP. Its other strings have separate merged addresses.
* Unique GOT cells bind the selected panic and Once methods and
  [allocator entries](../RE-002-node115-jemalloc-source-link/).
  The placement assumes the probe's `_rjem_je_malloc` and
  `_rjem_je_sdallocx` requests resolve to the matching public
  `_rjem_malloc` and `_rjem_sdallocx` roles. A JUMP_SLOT and its PLT
  instruction identify the external unwind import. The values at
  those sites are link addresses. Actual process-wide hook state,
  allocator behavior and the external unwinder remain separate.

The [plan](forecast.json) retains the exterior sites and all 30
symbol, addend, offset and displacement calculations. Both 00 and cc
fills produced [the same digest](freeze.log). The first
[comparison](disclose.log) had no differing bytes. [Validation](verify.py)
requires complete compiler symbols, section sizes, target FDE ranges,
CFI, CIE, personality, exception tables and type records, including
the two remaining external boundary operands from the earlier proof.
It rejects 813 single-byte changes, 960 field bit flips, 24 witness
changes and four forbidden reads. No entry is selected by reading
one of the replaced compiler fields from the target.

## Reproduction and negative results

From the repository root with Python 3.12 and Capstone 5.0.7, run

```sh
p=research/work-items/RE-009-i3910-default42
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/BUILD.sha256"
python3 -B "$p/forecast.py"
python3 -BO "$p/verify.py"
python3 -B "$p/links.py"
python3 -B tools/run_tests.py --only tests/test_revm_bytecode_default_115.py
```

For a fresh Linux build with the prior locked Rust cache, run

```sh
p=research/work-items/RE-009-i3910-default42
d=$(mktemp -d work/default42.XXXXXX)
bash research/work-items/RE-009-i3910-default34/build.sh "$d"
python3 -B "$p/links.py" "$d"
```

The first [Linux build](build.log) from the integrated checkout passed
the object comparison but [failed full probe identity](linux.log).
The [second build](recompile.log) from the original source root with
the same [seven inputs](BUILD.sha256) [passed the original check](confirm.log).
[Both observations](relocated.json) reproduce all 17 selected methods,
constants, tables, loader slots and other saved records. The file
hashes differ. On Boat 08, [section comparison](sections.json) found
29 identical allocated sections, a different GNU build ID, nine
different symbol names and different symbol and string tables. Symbol
values, sizes, binding, type, visibility and section indexes agree.
Reproduce the comparison using `links.py ORIGINAL_DIR RELOCATED_DIR`
with pyelftools. Logs use `<tree>` for the scratch checkout path.

[The historical registry test](registry-before.log) failed before this
change. It required the original row at `0x5be6db0` even after its
wave-six partial placement. It would also reject the new `0x4350040`
placement. The [test](../../../tests/test_revm_bytecode_default_115.py)
now requires all three original rows, checks target bytes and the
source hash at every subsequent placement, and requires a strictly
shrinking subset of the original mask. The original compiler comparison
and its negative controls remain in force.
