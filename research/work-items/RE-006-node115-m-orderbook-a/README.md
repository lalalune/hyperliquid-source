# RE-006 #3915 · Cancellation ID set construction

Can both paths of both cancellation selectors reproduce the entire
sort-and-build function between iterator selection and the vector and
tree helpers? Linux x86-64 #115 only, ELF virtual addresses. Main at
`45bdeafe4ff102700e1fd6186ba8396f6b380345`. Node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

The RE-006 book-transition work is valid on this revision. Local
#3915 evidence and docs/TASKS.md establish the cancellation scope.
The issue account and live metadata could not be independently checked
offline. The catalogue had zero orderbook extent mismatches and zero
registered intervals intersecting these four FDEs. The seed list is empty.
The [selectors](../RE-006-i3915-cancel-selector/README.md) identified the
edges, [primary collector](../RE-006-i3915-slab-id-collection/README.md)
compared the 460-byte callee, and [combined collector](../RE-006-i3915-combined-ids/README.md)
retained two 974-byte negative results. The other
[set family](../RE-001-node115-slab-oid-sets/README.md) is at 0x22ba390
and 0x22bf3b0. New here are four complete intermediate bodies.

| Selector call | FDE interval, exclusive end | Vector call target | Raw | Outside RELA |
|---|---|---|---:|---:|
| 0x591316d | 0x5346fe0..0x53471c9 | 0x5b84420 | 466/489 | 465/465 |
| 0x591332d | 0x5346be0..0x5346dc9 | 0x5b84420 | 466/489 | 465/465 |
| 0x591324e | 0x53483d0..0x53485a4 | 0x5b712f0 | 441/468 | 440/440 |
| 0x591340e | 0x5346040..0x5346214 | 0x5ba2d60 | 441/468 | 440/440 |

Observed from work/index/node-115-fde.tsv and checked against signed
PC-relative starts and ranges in .eh_frame. Replay decodes each selector
from its FDE start. Primary copies 80 bytes in five vector loads, combined
uses memcpy for 152. Zero length returns an empty descriptor with optional
deallocation. Singleton bypasses sorting. Unsigned insertion sort handles
2 through 20, larger lengths use slot 0x64e4df0. Nonempty paths hand the
sorted range to 0x51d18c0. Cleanup also calls the deallocator and resumes
unwinding. See offline.log for every call field and raw difference.

Inference from the callers and Rust rebuild is BTreeSet construction over
eligible primary IDs or live primary IDs chained with secondary keys.
The independently authored projections use the repository MIT L1Map
and adapt allocator and row definitions from RE-006-i3915-combined-ids.
The opaque row fields and original types remain uncertain. The generic
sort and bulk-build caller belongs to rust-alloc. candidates.json marks
that dependency explicitly. No first-party byte credit is requested for
sysroot code. No registry or gates changed.

## Code generation

Ordinary ThinLTO gives 356 and 335 bytes. For reproducible code generation
replay.py takes the saved Rust post-ThinLTO IR, adds an outer insertion
loop unroll count of two and runs LLVM loop-unroll and instcombine.
The resulting predecessor load still computes current minus eight.
An explicit IR strength reduction carries that address through a phi.
For base B, the first current pointer is B+8 or B+16 after the optional
single insertion, so the predecessor is B or B+8 respectively. After
each pair current advances by 16, making the old current+8 the next
predecessor. The script checks both recurrences, preserves loads and
stores, runs the LLVM verifier and emits whole ELF sections with llc.
This is a source-derived custom compiler pipeline. It does not establish
original compiler options. No target bytes enter code generation.

bodies.bin contains four unplaced compiler sections in table order.
records.json retains ELF symbol names and 26 four-byte call fields,
PLT32 or GOTPCRELX, addend -4. Only these fields are masked.
Replay checks each decoded target against its recorded destination.
Raw equality 1814/1914, normalized equality 1810/1810. All four are
normalized-only. The recorded bindings include observations from the
target. Independent placement, GOT contents, helper internals, exception
metadata equivalence, data, vtables, whole-ELF identity and end-to-end
cancellation behavior remain open. The tests execute the Rust model
only. They do not run the custom object or any captured code.

## Replay

Run from repository root with Rust 1.95.0 (59807616e), Cargo 1.95.0
(f2d3ce0bd), matching llvm-tools LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.32.

```sh
bash research/work-items/RE-006-node115-m-orderbook-a/replay.sh
```

This checks the manifest, runs the model and L1Map tests and compares a
fresh build with all packet outputs. Exact cargo, llvm-dis, opt and llc
arguments are in replay.sh and compile_sets in replay.py. For initial
generation use `python3 -B research/work-items/RE-006-node115-m-orderbook-a/replay.py --write`.
Corruption controls per body reject truncation, missing RELA, cutoff
21 changed to 20 and altered call displacement. Two fresh builds agreed.
During initial inspection make doctor ran and make verify passed artifact
and import checks before the pre-existing tools/elf_index.py packet hash
mismatch. Full integration checks are centralized.
