# RE-012 #3911 · The state behind the profiled lock

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 594b38cd73. Static only. All addresses are ELF VAs with exclusive ends.

## Question

Can the [whole-lock cleanup](../RE-012-i3911-lock-drop/README.md)
still match if its 20-byte state placeholder is replaced by a real
parking_lot lock containing an engine? Which parts of the cleanup
also appear in the [slow builder](../RE-008-slow-abci-engine-115/README.md)?

## Observations

In the retained [caller bytes](records.json), 0x5a6c21c calls 0x567bd50.
Two 0xb28-size operations precede the call to 0x567bc40 at 0x5a6c25d.
The latter builder's unwind calls 0x5626340, which passes +0x6a8 to
0x5628d20. Separately, within 0x5649680..0x5649deb, calls at 0x5649d4d,
0x5649d5a and 0x5649dad target 0x56419c0. These are selected references.

| Property | 0x5628d20..0x5628dc9 | 0x56419c0..0x5641a56 |
| --- | --- | --- |
| First pointer | +0x458 | +0x450 |
| Pointee drop | 0x563e6b0 | 0x5642360 |
| Allocation size | 0x4e38 | 0x42c8 |
| Size load offsets, normal and unwinding | 30, 102 | 23, 86 |
| Atomic reference | +0x460 | +0x458 |
| Final drop 0x56324b0 | +8 | +0 |
| Raw equal | 144/169 | 122/150 |
| Equal outside nine four-byte fields | 133/133 | 114/114 |
| Swapped sizes, equal outside fields | 129/133 | 110/114 |

Both use 0x64df4a0 for deallocation and decrement a strong count.
The zero path uses 0x64e76f8 to reach 0x5a8c0f0. This decrements the
second count at +8 and conditionally releases 24 bytes. On a normal
exit each engine tail jumps to 0x56324b0. During cleanup it calls
the same helper then resumes unwinding. The two payload drops have
distinct call targets in both images. The final drop and Arc release
are shared in each image.

## Interpretation and tests

[Engine](engine.rs) declares a Box, an Arc and a trailing object with
a destructor. The latter occupies the first 0x450 bytes in memory.
The unwrapped engine has size 0x478. A parking_lot 0.12.3 RwLock
around the larger-payload variant occupies 0x480. This accounts for
the common eight-byte shift. In the earlier lock model this field
was opaque. In this build the first edge from the parent goes to
the matched lock destructor and the parent retains its 226/226 match.
The slow constructor's calls fit a bare engine. This is a type
hypothesis. The summary, spare words and discriminant serve as
stand-ins, and an eight-byte [shared value](shared.rs) does not
identify its source type. An earlier String payload gave a 57-byte
Arc release. A bare leading word without the lock's interior mutability
let the compiler place state first and changed the parent to 293 bytes.

[Replay](engines.py) checks two independent regular builds and two
controls. Each control exchanges the heap extents only. Both functions
retain their exact lengths and fail in the two size immediates, two
bytes per immediate. Single low-bit flips in all 319 target bytes,
including relocation operands, and short, extended and shifted inputs
are rejected. The [log](offline.log) includes all seven comparisons.
The existing lock comparator authenticates the ELF, extracts linked
.rela.text fields, checks a shared referent mapping, follows the PLT
import, and compares FDE extents, CFI instructions modulo trailing
zero padding and LSDA data. Each new comparison has five call-site
ranges. CIE links, personality and address placement remain separate.

## Scope and remaining gaps

No new window or gate change. The [inventory](../RE-012-node115-transport-function-inventory/README.md)
lists 0x56419c0 as a caller-based lead. This build attributes its
shape to the engine inside the ABCI constructor. The lock helper
0x5628d20 also has callers outside transport. Ownership of these
generic instances needs review. The other five comparisons already
have coverage, including the consensus Arc instance. The 20-byte
payload and summary boundaries differ from 4803, 3451 and 583 native
bytes respectively. Those bodies, nested data and vtables, previous
observer and stream gaps, and the complete owner set remain open.

## Reproduce

Use Linux x86-64, rustc 1.95.0, Python 3.12 and fresh output paths.
The [build](build.sh) reuses the tracking constructor's locked workspace
and the previous lock probe. It re-exports its existing parking_lot
dependency and replaces the state field's definition in the scratch copy.
The profile retains ThinLTO, checked overflow except in hashbrown, 48
model codegen units and tikv-jemallocator 0.6.0. No binary is executed.

```sh
d=research/work-items/RE-012-i3911-lock-engines
bash "$d/build.sh" work/i85/e1
bash "$d/build.sh" work/i85/e2
python3 -B "$d/engines.py" work/i85/e1 work/i85/e2
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
