# RE-001 #3906 · Consuming tree iterators in map conversions

Foundation dependencies rust-alloc and rust-core. Linux x86-64 node
#115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 25a15122fe. Do the row layouts used to build trees also
account for the code that moves them back into contiguous storage?

## Observations

ELF virtual addresses, exclusive ends. Each range is a complete
.text FDE with incoming sites from the E8/E9 scan listed below. Each
independent object symbol has one masked match across all FDEs.

| FDE | Caller and site | Row bytes | Raw equal | Outside fields | LSDA bytes |
|---|---|---:|---:|---:|---:|
| 0x235a510..0x235a8b8 | 0x2db7800 +0xc6 | 136 | 869/936 | 860/860 | 84 |
| 0x2362530..0x2362849 | 0x2dc17f0 +0xaf | 176 | 708/793 | 697/697 | 100 |
| 0x2363bf0..0x2363f85 | 0x2dc6610 +0xcd | 128 | 848/917 | 841/841 | 84 |
| 0x2374730..0x2374ac3 | 0x2e098e0 at 0x2e0bac9, 0x2e0fb2b and 0x2e0fd3f, 0x2e20050 at 0x2e2014d | 96 | 835/915 | 823/823 | 96 |
| 0x2352840..0x2352bb0 | 0x2dc83f0 +0xb1 | 112 | 795/880 | 784/784 | 100 |
| 0x1c59d10..0x1c59dd7 | 0x1d04bc0 +0xc4b | 136 | 187/199 | 187/187 | 0 |

Six qualified bodies, none raw-identical. 4242/4640 raw and
4192/4192 outside 112 four-byte PLT32 or GOTPCREL operands with
addend -4. All six CFI programs and all 464 exception-table bytes
agree. No twins credited. [census.json](census.json) records the
object symbols, masks, raw mismatches, callers and helper comparisons.

The first three symbols instantiate Vec::from_iter on a consuming
BTreeMap iterator. Each calls its own 938-byte dying_next helper five
times across normal and exceptional paths. All three helpers qualify
in the corresponding object sets (0x244a820, 0x244cd00, 0x2449d10).
The 136- and 128-byte probes also reproduce the iterator and vector
destructors at 0x2480ab0 and 0x22ff310, 0x2481e00 and 0x2312c60.
Changing three codegen units to four preserves both collectors.

The fourth collector uses a 32-byte key and a 64-byte value containing
a set. Its caller 0x2e20050 also calls the [set promotion](../RE-001-foundation-unwind-pair/)
at 0x2e20211. Both three and four units reproduce this collector.
The three-unit build also matches the 123-byte iterator destructor
0x2484070, 98-byte guard 0x2433ef0 and 192-byte vector cleanup
0x22ff3a0. The step at 0x2442f30 (958 vs 938) and set drop at
0x24716c0 (730 vs 730) differ.

The fifth collector is called at 0x2dc84a1, before the
[112-byte promotion](../RE-001-foundation-nested-promotion/) at
0x2dc855b in the same insert. With three units, taking the address of
drop_in_place for Vec of (u64, E104) changes the collector from 784
bytes to 880. The first difference is at +0xb5. The E104 layout
comes from the MIT exchange-begin-block-drops-wave2 probe. In this
build the dying_next step at 0x244ea80, element destructor at
0x243a410, iterator destructor at 0x247ef90 and guard at 0x2434b60
all qualify (938, 189, 95 and 95 bytes). The vector destructor at
0x2300d00 remains 95 vs 36. Its separate match in
[wide-collect](../RE-001-foundation-wide-collect/) uses a different
partition. These builds do not establish a single linked call graph.

The last symbol drops a DedupSortedIter from the tagged bulk loader.
The remaining vector advances by 0x88. At 0x1c59da5, a dword
comparison against 1 at +8 guards release of a buffered row whose
capacity and pointer are at +0x58 and +0x60. Extending the two-state
tag to three states changes only byte +0x98, from 1 to 2. All three
allocator references use slot 0x64df4a0. The first loads a register,
the second calls and the last tail-jumps.

## Inferences and unresolved calls

The probes reuse the [tagged](../RE-001-foundation-tagged-tree/),
[176-byte](../RE-001-foundation-unwind-pair/) and
[128-byte](../RE-001-foundation-insert-2dc6610/) layout models.
The 176-byte case needs five units here. Four gives 633 bytes.
Its guard at 0x2431ed0 qualifies, but three other destructor probes
miss at 0x2437be0 (355 vs 358), 0x24808e0 (98 vs 123) and 0x2313020
(194 vs 194 with instruction differences). All five reserve helpers
are 117 bytes against 142 at 0x231e050. Row ownership and original
application types remain unresolved. Next test a model of the
176-byte row using the actual cleanup chain from 0x2437be0.

Helper checks compare text only and receive no credit. GOT addends,
the memcpy GLOB_DAT and the _Unwind_Resume JUMP_SLOT are checked.
There are no other data or vtable operands in these six bodies.
Allocator internals, helper unwind metadata, final linking and
whole-node identity remain open. No gate change.

## Reproduction

From the repository root on Linux x86-64 with CPUs 0–4, rustc 1.95.0,
Python 3.12.3 with assertions, Capstone 5.0.7 and pyelftools 0.33.
[build.sh](build.sh) compiles the MIT ring-row and tagged probes twice
using the sysroot and the existing L1Map source. No executable runs.
[census.py](census.py) adapts the MIT tree-collect comparison, checks
object hashes, rejects both one-byte shifts and length changes per
body, flips each of 37120 bits and rejects all 112 redirected operands.

    set -eu
    p=research/work-items/RE-001-foundation-consuming-tree
    d=$(mktemp -d work/consuming-tree.XXXXXX)
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/offline.log"
    cmp "$d/offline.log" "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x1c59d10 --stop-address=0x1c59dd7 artifacts/node/115/hl-node

Use --write on the census command to regenerate the archive. Stage
the packet, run python3 -B "$p/register.py" and then make catalogue.

Rebuilt with l1_map.rs at 59acb350b5, remapping the checkout root to
`.` for stable panic paths. The probe object hashes changed. All archived
function bytes, field offsets and destinations stayed identical. ThinLTO
local symbol suffixes can change with the object hashes.
