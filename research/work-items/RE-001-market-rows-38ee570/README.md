# RE-001 #3906 · Two market user map destructors

Foundation, rust-core dependency. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8fd44d014f. The [market parents](../RE-001-market-cleanup-38ff0f0/)
left both user map cleanups at 363 compiled bytes versus 284. Can a
single build reproduce both full routines and distinguish their edges?

## Observations

| Parent and caller sites (jump, unwind call) | Complete target extent | FDE | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| 0x38ff0f0 at 0x38ff2e0, 0x38ff3ce | [0x38ee570,0x38ee68c) | 0x1220be8 | 251/284 | 244/244 |
| 0x38eb770 at 0x38eb960, 0x38eba4e | [0x38ee690,0x38ee7ac) | 0x1220c34 | 251/284 | 244/244 |

Both 760-byte parents pass the field at +232. In each cleanup the
first word is negated. Without signed overflow the ring cleanup runs
and the nonzero capacity releases 112 bytes per slot through 0x64df4a0.
Overflow takes the tree path. The routine initializes the consuming
iterator on the stack, calls 0x39089d0 and cleans up the value at
node +8 + 88 times the returned index. The exceptional path runs the
iterator guard. The two roots have distinct code addresses, callers
and three different direct targets. The iterator is shared.

| Role and field offset | First | Second | Supporting comparison |
|---|---|---|---|
| Deque +0x59 | 0x458e360 | 0x4591100 | direct, 226/226 each |
| Value +0xbf | 0x38fde50 | 0x38fdec0 | fields, 84/84 each |
| Guard +0x10a | 0x38f3fb0 | 0x38f4010 | rows, 83/83 each |

## Inferences, build variants and limits

[rows.rs](rows.rs) reuses the project's L1Map and the market packet's
representative user and field layouts. A 20-byte key and 88-byte value
explain the stride. Two generic markers distinguish instantiations.
The wrapped model gives the value destructor a separate call boundary.
A transparent ManuallyDrop owner releases the fields once in ordinary
Rust field order. This tests a compiler boundary. The private wrapper,
type names, market identities and original optimization flags are unknown.

[build.sh](build.sh) compiles both markers together with Rust 1.95.0,
ThinLTO, checked overflow and the existing allocator shim. The rows
build uses eight codegen units and LLVM inline threshold 295. The same
source at the default threshold gives two 102-byte negative controls.
The field destructor emits 202 bytes and the deque destructor 278 bytes
in rows. The fields build changes to four units for the 112-byte value
cleanup. The direct build uses four units, default threshold and plain
field ownership for the 262-byte deque cleanup. Supporting comparisons
check each child symbol and target operand. These are separate builds.

The two iterator symbols share one section in rows. Its 938-byte
body differs at 771 bytes outside compiler fields. The second guard
references the first iterator alias. Replay checks the symbols' shared
section, offset and extent, and separately verifies all 938 bytes of
the earlier [linked iterator](../RE-002-node115-wave20-mono-link/).
All seven supporting addresses already have registry entries. No
helper, alias, first-party or acceptance credit. Simultaneous helper
identity, deeper calls, allocator and panic bodies, linked placement,
helper unwind, CIE identity, other data, vtables and whole ELF remain open.

## Checks and reproduction

[bodies.bin](bodies.bin) retains the two complete STT_FUNC sections.
[census.json](census.json) retains raw ELF bytes, operand checks,
negative builds, helper comparisons and unwind records. Only ten
disjoint four-byte PLT32 or GOTPCREL fields with addend -4 per root
are excluded. Replay checks the slots, PLT import, full destinations,
76-byte FDEs including range, CFI and both relocated fields, and the
44-byte exception tables. The CIE distance and placed pointers are
excluded from raw CFI comparison. The unlinked root bodies coincide.
Swapping the three differing references passes masked equality and
fails the destination check. Every single-byte bit flip, one-byte
shift and both length changes are rejected.

Run from the checkout root with fresh directories. The linker is true.
No probe or captured binary runs. [offline.log](offline.log) records
versions, input hashes and raw comparison output.

```sh
p=research/work-items/RE-001-market-rows-38ee570
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" market-rows-a
bash "$p/build.sh" market-rows-b
python3 -B "$p/census.py" work/market-rows-a work/market-rows-b
for pair in '38ff0f0 38ff3e8' '38eb770 38eba68' '38ee570 38ee68c' '38ee690 38ee7ac'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use `--write` on the census command to regenerate retained comparisons.
Initial registration uses `python3 -B "$p/register.py"` and `make catalogue`.
