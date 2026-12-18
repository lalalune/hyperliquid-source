# RE-010 #3924 · Numeric cancellation conversion at 0x231c580 and 0x5b2fa90

Action dispatch, **rust-alloc dependency only**. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e63905d80d. All addresses are ELF virtual addresses. Static
comparison only. No captured binary ran.

## Evidence

Which order-ID batches share the conversion code? Four entry calls
reach three 331-byte batches. Each compares the length with 10001 at
+0x21 and branches below that threshold at +0x28. The conversion call
is at +0x73 and the result collector call is at +0x12b.

| Entry + call offset | Batch | Conversion | Result collector |
| --- | --- | --- | --- |
| 0x2608d60 +0x9b | 0x2c2c470 | 0x231c580 | 0x231d1c0 |
| 0x2c0ede0 +0x464 | 0x2c2c470 | 0x231c580 | 0x231d1c0 |
| 0x5208530 +0xd0 | 0x5568930 | 0x5b2fa90 | 0x5b320d0 |
| 0x5208370 +0xd0 | 0x55687e0 | 0x5b2fa90 | 0x5b31ea0 |

The central loop at +0xa0 and the shared outer loop at +0xb0
read a qword at +0 and dword at +8 in each 16-byte
input. In each 32-byte output it writes that dword at +0, zero at +8
and the qword at +16. The numeric order ID, asset and enum names in
[convert.rs](convert.rs) are inferred from the
[batch callers](../RE-010-node115-batch-handlers/README.md) and the
[client-ID counterpart](../RE-006-i3915-client-batch-collect/README.md).
The two outer result collectors are shared with that counterpart and already registered.

## Implementation and comparison

[census.py](census.py) follows the conversion function's PLT32 relocation to
the Rust Vec SpecFromIterNested specialization. Both fresh object builds
agree on the edge, unplaced body, relocations and frame. An initial probe
using the client-ID packet's allocator shim produced the same extent but
36 differences outside relocation fields. At +0x57 it compared with 8 and
branched above or equal to malloc. The locked tikv-jemallocator build
compares with 7 and branches below or equal to mallocx as in the target.

That default build is 319 bytes. For the central copy, adding
`-Cllvm-args=--machine-sink-load-instrs-threshold=8` gives 300 bytes from
the same source. It loads the input allocation pointer before the loop at
+0x87, where the outer build defers the load until +0xe2. This is a
reproduction setting. The original build flags remain unknown.

| Complete FDE, end exclusive | Raw equal | Equal outside fields | Field offsets in hex |
| --- | --- | --- | --- |
| 0x231c580..0x231c6ac | 276/300 | 276/276 | 42 5f 77 da 120 128 |
| 0x5b2fa90..0x5b2fbcf | 301/319 | 295/295 | 42 5f 83 ed 133 13b |

Two dependency windows, zero raw-identical, two relocation-qualified,
zero unmatched. [census.json](census.json) contains target bytes, raw
comparisons, fields, bindings, paths and frames. [bodies.bin](bodies.bin)
concatenates the unplaced compiler sections in table order. Per copy,
the first five four-byte GOTPCREL fields resolve through RELATIVE slots for
allocation failure, malloc, mallocx and two sized releases. The last PLT32
field reaches the resume stub and its _Unwind_Resume JUMP_SLOT.
Changing the low bit at each byte individually fails the comparison.

The normalized CIE, CFA program, personality name and LSDA agree under
tools/unwind_compare_115.py. The protected span +0x40..+0x46 has a
cleanup landing at +0x109 centrally and +0x11c in the outer copy.
It checks the original capacity and can release the input before resuming.
Three independent metadata mutations per copy are detected.
This excludes final pointer placement, personality code and table padding.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7, pyelftools
0.33 and rustc 1.95.0. The verifier uses the action dispatch logic harness's
locked offline release dependencies. The Rust test uses the host allocator.

```sh
p=research/work-items/RE-010-node115-cancel-oid-conversion
python3 -B "$p/census.py" --write
python3 -B "$p/census.py" >work/oid-repeat.log
cmp work/oid-repeat.log "$p/offline.log"
rustc +1.95.0 --edition=2021 --test "$p/convert.rs" -o work/oid-test
work/oid-test
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_re010_cancel_routing_115 tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The Rust test checks layout, order and numeric payloads for 0, 1, 2, 9999
and 10000 rows. The upper limit is a caller check. No credit for the
callers, runtime allocation routines, vtables or other helpers. No gate
change. Next isolate the duplicated conditional move in the count update
at 0x5568930 +0xa5. A scratch batch build gave 327 bytes against 331.
