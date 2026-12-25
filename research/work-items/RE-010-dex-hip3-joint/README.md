# RE-010 #3920 · Does the boxed Hip3 seed reach the matching cleanup?

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 21e3416e6a with the [seed link](../RE-010-dex-hip3-linked/)
and [cleanup link](../RE-010-dex-hip3-cleanup/) packets. Static only.
Addresses are ELF VAs. Ends are exclusive.

## Observation

One rustc 1.95.0 ThinLTO build reproduces both sides of the cleanup
edge. In #115 the rel32 at 0x4e17580+302 selects 0x4df44d0. The four
fields at +183, +228, +240 and +333 in that 351-byte function select
0x51db960, 0x524cbb0, 0x5859b30 and 0x4dfe280 respectively. The earlier
seed link missed all four. The standalone cleanup build did not have
the caller. In this build all five functions qualify at the destinations
reached from the compiled seed. The three 938-byte iterators have
distinct linked addresses and distinct target FDEs.

| Reached group | FDEs | Raw equal | Outside RELA |
|---|---:|---:|---:|
| Seed 0x4e17580, u8 0x549df20, error 0x4892290 | 3 | 533/605 | 529/529 |
| Display 0x57a6f70 and Expected method 0x5616770 | 2 | 37/41 | 37/37 |
| Schema drop 0x4df44d0 and eight descendants | 9 | 5074/5305 | 5061/5061 |
| Total | 14 | 5644/5951 | 5627/5627 |

One raw and thirteen relocation-only matches. [records.json](records.json)
includes all FDE extents, object and target hashes, field offsets, kinds,
destinations, constants, CFI and nine LSDAs. [offline.log](offline.log)
gives per-body counts. No new registration or gate change.

## Comparison and controls

[verify.py](verify.py) walks direct references from the seed and follows
the Expected table at 0x64a8db8 through its method at +24. It resolves
each rel32 separately in the captured node and the compiled image.
For a direct destination it checks the linked STT_FUNC, the defining
object and section in the LLD map, and the complete #115 FDE. It checks
GOT destinations against the previous #115 bindings and linked symbols,
memcpy and unwind imports against dynamic relocations, and data against
the object and both images. Three Locations include the path and line
and column. The comparison masks only the 81 four-byte object RELA
fields with addend -4. Each single omission and each changed entry
byte fails qualification. A single bit flip in each field survives the
mask but changes its decoded address.

The five-unit link has two 351-byte functions with the same mangled
name. Redirecting the seed to the second one passes masking but
disagrees with the local definition's map address. Only the reached
copy is counted. In the four-unit control without the two additional
consumers, the seed still matches and a qualifying 351-byte copy is
present, but the seed actually calls a 359-byte copy. No prefix or
padding comparison is made for that mismatch.

## Reproduce

From the repository root on Linux x86-64 with fresh directories, Python
3.12.3, pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e,
LLVM 22.1.2, bundled LLD), run

~~~sh
p=research/work-items/RE-010-dex-hip3-joint
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in a b; do
    python3 -B "$p/verify.py" "work/joint-$n" --build >"work/joint-$n.log"
    cmp "$p/offline.log" "work/joint-$n.log"
done
~~~

The locked batch 10 dependencies and temporary serde_core result
branch come from the [boxed build](../RE-010-dex-hip3-boxed/census.py).
Omit --build for those existing directories. The verifier checks
records.json by default. Use --write to regenerate it. The final driver
uses opt-level 3, checked overflow, five codegen units, v0 mangling,
ThinLTO import limit 70 and saved objects. Both builds reproduced the
report. Neither executable was run.

## Inference and limits

[seed.rs](seed.rs) retains Set::append and VecDeque of Hip3Schema
push_back as additional consumers. Their effect on code generation
does not establish the original source or compiler partition. This
is a joint static comparison. The [first-field](../RE-010-dex-hip3-first/)
normal-return exclusion still applies. The external helper bodies,
global symbol and data layout, personality implementation and enclosing
readers remain outside these 14 functions. Next resolve the 0x1c31270
and 0x4ae7bd0 reader divergences around their visitor construction.
