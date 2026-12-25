# RE-002 #3929 #11387 · Which Rayon jobs own the three remaining StackJob misses?

Foundation / vendored-crates. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d906e7bb00. Static comparison only. No gate change.

## Observed

[records.json](records.json) uses unrebased ELF VAs and exclusive FDE ends.
Each line below is a separate target range. Within each group both joins
load the queued job with LEA (field +264), call the inline job (+750 or
+731), and call a common bridge (+499 or +496). That bridge is also
called by the queued job at field +118 and the inline job at +100.
The joins call their respective cleanups at +965 and +946.

| Start | Role | Bridge or caller | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| 0x35cce20 | join | 0x3ebe3f0 | 881/983 | 875/875 |
| 0x3b8ab50 | join | 0x3ebe3f0 | 861/964 | 856/856 |
| 0x3720eb0 | queued | 0x3ebe3f0 | 482/549 | 481/481 |
| 0x35c63f0 | inline | 0x3ebe3f0 | 260/302 | 258/258 |
| 0x544b8c0 | join | 0x5b37320 | 879/983 | 875/875 |
| 0x59df570 | join | 0x5b37320 | 875/964 | 856/856 |
| 0x566cc50 | queued | 0x5b37320 | 496/549 | 481/481 |
| 0x54477a0 | inline | 0x5b37320 | 262/302 | 258/258 |
| 0x29e1530 | zip cleanup | 0x2957750 | 148/160 | 148/148 |
| 0x36ce180 | zip cleanup | 0x35cce20 | 148/160 | 148/148 |
| 0x29e2930 | chain cleanup | 0x29552b0 and 0x29570e0 | 286/302 | 286/286 |

The 11 ranges cover 6,218 B with 5,578 raw equal and 5,522/5,522 fixed.
Zero fully raw-equal windows. Six unique object bodies occupy 3,260 B
in [bodies.bin](bodies.bin). Shared bodies use the same offset. The
other three join cleanups at 0x3cee7b0, 0x5621ea0 and 0x5a3cb60 are
already registered and are witnesses only. The third zip caller
0x2957750 calls 0x29f9300 at 0x2957907 and 0x29e1530 at 0x2957c1d.
Its bridge calls back into this join at 0x29f961b.

## Implementation and controls

[main.rs](main.rs) uses the independent SnapshotRoot and visit_group
from src/node115-db, a mutable slice zipped with an owned array of
group references, and try_for_each. The 16-child model follows
[the Locus split](../RE-009-node115-locus-root-worker-order) and
[the status handoff](../RE-009-node115-root-status-handoff).
The 24-byte destination and 16-byte source strides also fit the
[59-slot path](../RE-009-i3910-a-root-dispatch). The 394-byte
consume_iter worker in this build agrees raw with 0x26e1660.
These comparisons cannot identify the array length, writer or tables.

The original map/collect candidate placed the drained slice at +24,
and compared a dword at +64. The zip job resets the slice at +40 and
checks a byte at +88. This fixes six bytes each at 0x29e1530 and
0x36ce180. The other job tests a list result at +32 and frees vector
capacity times 20 at 0x29e29c8. A VecDeque parallel iterator chains
two slices before filtering 20-byte keys. Its Chain job matches, while
the same build's slice job misses 48 fixed bytes. The previous 96-byte
element candidate missed 50. This supports the layout, independently
of the [compact peer](../RE-009-abci-begin-compact). The predicate,
application owners and actual element types remain inferred.

With Rayon 1.10.0 and crossbeam-deque 0.8.5 fixed, rayon-core 1.12.1
matches both 549-byte queued jobs. Changing only rayon-core to 1.13.0
gives 557 B. The other nine bodies agree under both locks, but all four
join references to sleep/counters.rs resolve to line 254 column 9
under 1.13.0. The target and 1.12.1 give line 258 column 9.
The deque positions agree at 64:33 and 407:29. The test checks suffixes,
positions and panic literal content. Absolute build paths differ.
[control.bin](control.bin) contains the aligned negative-build bodies.
The full 557-byte alternatives are in control_hex.

[jobs115.py](jobs115.py) resolves STT_FUNC symbols through relocations
and checks the linked call graph including duplicate local symbols.
The [StackJob comparator](../RE-002-rayon-stack-strides/jobs.py)
masks only the 174 four-byte PC32, PLT32, GOTPCREL and TPOFF32 fields,
checks local panic-count displacements, rejects a one-byte boundary
shift, first-byte flip and omitted first relocation, compares CFI
apart from trailing zero padding, and compares 628 LSDA bytes.
Each target destination is decoded separately. This leaves linker
placement, full exception metadata, crossbeam and wake helper identity,
panic vtables, runtime behavior and the source lock open. The compiled
597-byte bridge misses 0x3ebe3f0 (575 B), 0x5b37320 (715 B) and
0x29f9300 (1,248 B). Next isolate why the 438-byte 0x457ccb0 worker
calls 0x41c70d0 on construction while the 394-byte worker omits it.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3,
pyelftools, Capstone and cached dependencies. [build.sh](build.sh)
uses the existing [locked probe](../RE-002-rayon-list-complete/probe)
and [control lock](../RE-002-rayon-stack-strides/control.lock).
Release ThinLTO, 16 CGUs, opt-level 3, overflow checks, save-temps,
tikv-jemallocator 0.6.0. Two clean builds per lock must agree. No
target or probe execution. [offline.log](offline.log) columns give
version, VA, source and target lengths, raw and fixed equal counts,
field count and checked LSDA length. Unequal lengths skip comparison.

The `linked` numbers in the records are addresses inside the linked probe and
follow the link host. They were recorded again on 2026-12-22 on another host;
bodies, relocations and comparison logs did not change.

```sh
p=research/work-items/RE-002-rayon-root-joins
bash "$p/build.sh" work/joins-a work/joins-b
python3 "$p/jobs115.py" work/joins-a work/joins-b
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial publication only, append `--write` to the comparison and
`--apply` to the registrar, then run `make catalogue`. The original
HSE rows and evidence remain available as prior candidates.
