# RE-005 #3912 · VoteGlobalAction tuple boolean

Component action-wire, dependency vendored-crates. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4afce5e6d6. Which pretty JSON tuples share a boolean writer?

## Evidence

ELF VAs. Dispatcher 0x36aef70 calls 0x46bd4e0 at 0x36b0549 with
Action, VoteGlobal, type and VoteGlobalAction. In the payload each
of these arms loads its tag, calls 0x471cb10, processes the first
element and on zero result loads from payload +8. census.json keeps
the branch bytes, first targets and six second calls.

| Tag | Tag load | Second call |
| --- | --- | --- |
| M | 0x46bd9f5 | 0x46bef69 |
| C | 0x46bdcb9 | 0x46bef9d |
| Z | 0x46bde7a | 0x46befc9 |
| aa | 0x46bdfa6 | 0x46befdb |
| A | 0x46be0f5 | 0x46bf029 |
| D | 0x46be769 | 0x46bf079 |

All six call 0x46758a0. FDE 0x12b566c covers [0x46758a0, 0x4675922).
At +10 and +15 the callee stores zero and sil to adjacent bytes.
The length comparison at +24 skips the grow call on inequality.
At +32 the indirect call uses 0x64e5f90 resolving to 0x43bbb80.
The shift by six at +45 and four 16-byte stores agree with 64-byte
Content entries. At +88 the code increments length. On unwind it
calls 0x46ecd10 at +111 and resumes at +119. The call at +124 uses
the cleanup panic slot. No vtable identified.

## Interpretation and comparison

driver.rs instantiates the six tuple arms with bool as second
element and existing first-element types. This accounts for the
observed low byte and tag zero as serde Content::Bool. It does
not establish parsing of arbitrary bytes, the first-element layouts
or caller equivalence. Count one dependency extent.

The isolated serde 1.0.229 profile outlines field and variant
methods and instantiates vector growth in the library. Without a
Content push there the preliminary one-unit build used a direct
call and measured 129 bytes. The paired two-unit control measures
134. Two clean Rust 1.95.0 one-unit ThinLTO builds with overflow
checks and opt-level 3 give identical records. 115/130 bytes
match raw. The object and linked code match 114/114 outside four
four-byte GOTPCREL or PLT32 operands with addend -4. Checks cover
all bindings, the unwind PLT symbol, capacity branch, stride,
length update, a one-bit change at every byte, changed masked
destinations and both shorter and longer extents.

CIE and FDE agree outside personality displacement, CIE distance,
initial PC and LSDA displacement. The 21 LSDA bytes through the
empty exception filter agree. The 20-byte cleanup panic matches
off relocations. Growth differs in size (100/88 node/build) and
Content drop has 30 differing bytes off relocations in 1,005.
Nested bindings, personality, full caller coverage and placement
remain open. No first-party or gate credit. Next resolve the
optional AssetWire path at 0x4675a10.

## Reproduce

Static only, from the repository root with GNU binutils, pyelftools
and cached locked dependencies. Use fresh directories. The reader
comes from RE-005-i3912-tagged-order-arms. offline.log uses the
same files staged in work/lane28/boolean.

```sh
d=research/work-items/RE-005-i3912-vote-global-tuple-bool
bash "$d/build.sh" work/lane28/ba
bash "$d/build.sh" work/lane28/bb2
python3 -B "$d/census.py" --builds work/lane28/ba work/lane28/bb2
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write on the paired check to regenerate bodies.bin and census.json.
Initial registration uses `python3 -B "$d/register.py"` and `make catalogue`.
