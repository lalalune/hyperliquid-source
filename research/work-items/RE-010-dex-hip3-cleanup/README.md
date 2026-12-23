# RE-010 #3920 · Which destructors does Hip3Schema actually call?

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis from d498b82184. All addresses are ELF VAs, ends exclusive.
No registration, additional byte credit, ownership change or gate request.

## Evidence

The [boxed link](../RE-010-dex-hip3-linked/) follows the call from
0x4e17580 +302 to 0x4df44d0. Its four outgoing cleanup targets all
failed in that build. The [seed packet](../RE-010-dex-hip3-seed/)
matched those targets separately. This experiment checks whether one
link can reproduce the root and every direct cleanup destination together.

| FDE interval | Inferred role | Raw equal | Fixed equal |
| --- | --- | ---: | ---: |
| 0x4df44d0..0x4df462f | schema drop | 308/351 | 303/303 |
| 0x4dfe280..0x4dfe2ec | action map cleanup | 90/108 | 88/88 |
| 0x524cbb0..0x524cf89 | action tree | 961/985 | 961/961 |
| 0x5859b30..0x5859da8 | action deque | 600/632 | 596/596 |
| 0x57dfa10..0x57dfb24 | deque cleanup guard | 262/276 | 260/260 |
| 0x5242510..0x524259b | user tree | 135/139 | 135/135 |
| 0x51db960..0x51dbd0a | scalar iterator | 906/938 | 906/906 |
| 0x51dc470..0x51dc81a | user iterator | 906/938 | 906/906 |
| 0x51e4170..0x51e451a | action iterator | 906/938 | 906/906 |

The root's displacement fields +183, +228, +240 and +333 decimal
lead respectively to the scalar iterator, action tree, deque and map
cleanup. Earlier results for those four were 766 fixed differences,
206 vs 985 bytes, 278 vs 632 and 109 vs 108. The last map's +26 and
+34 return to the very same two symbols as +228 and +240. The deque's
+557 and +589 and guard's +253 select one BTreeMap drop. Three unlinked
139-byte symbols have its exact body. The final executable retains
two that both reach the user iterator at field +119, including an
unused alternative drop_in_place of the set. The third is absent in
the link and its object relocation instead names the scalar iterator.
The traversal follows the reached symbol and counts only one target.

## Implementation and comparison

[drop.rs](drop.rs) extends the MIT constructor probe with a scalar
BTreeMap consumer and links as a binary. The caller mix and four codegen
units are experimental. Three units give 360 bytes at the 351-byte root.
Both use rustc 1.95.0, opt-level 3, checked overflow, v0 names, saved
objects and the [visitor](../RE-010-dex-hip3-visitor/) locked batch 10
rlibs including tikv_jemallocator. The driver uses rustc's default LTO
setting. The batch 10 assumptions about the types and allocator-api2
stand-in still apply. Neither probe nor node runs.

[verify.py](verify.py) follows the output objects from the unique
Hip3Schema drop, checks the complete STT_FUNCs and target frames, and
decodes every destination again in the final probe ELF. [records.json](records.json)
records body digests, raw differences, edge tuples (offset, ELF kind,
node destination, class), both frame encodings and eight LSDA payloads.
Report symbols elide crate disambiguators and LLVM suffix numbers.
The nine distinct functions qualify only after 61 four-byte RELA fields
at addend -4, 5,074/5,305 raw and 5,061/5,061 fixed. No other mask.
Every entry corruption and omitted field fails. Each redirected field
survives masking but changes its decoded destination.

The two images independently resolve 16 internal transfers, 33 GOT
references, five resume PLT references and seven compiler Locations.
The two navigate.rs descriptors share the path at 0x43a956 and identify
600 column 48 and 198 column 39. No vtable reference occurs in these
fields. Node placements use previously observed addresses. The linker
layout, allocator and panic implementations, unwind runtime, full
inventory and component identity remain open. The upstream boxed
seed is still in a separate build. Next seek a single link preserving
both that caller and these nine bodies.

## Reproduce

Linux x86-64, Python 3 with pyelftools and Capstone, offline rustc
1.95.0 and the batch 10 locked dependency sources. From the repository
root with fresh work directories run

~~~sh
p=research/work-items/RE-010-dex-hip3-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in a b; do
    python3 -B "$p/verify.py" "work/cleanup-$n" --build >"work/cleanup-$n.log"
    cmp "$p/offline.log" "work/cleanup-$n.log"
done
~~~

Omit --build for existing visitor builds. Use --write to regenerate the
JSON. See [offline.log](offline.log) for the repeated result.

Replayed 2026-12-22 from builds under two paths of different length. Bodies and
logs are identical; `canonical()` also folds v0 back-references, whose spelling
moves with the crate hash.
