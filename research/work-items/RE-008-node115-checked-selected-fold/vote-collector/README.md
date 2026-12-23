# RE-008 #3926 · Resolve both vote address iterator calls

Consensus vote input, L1 shared and alloc dependencies. Linux x86-64
node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5ec35a5a84ca45118445ce0806ad29922b2d17db`. MIT replay,
Rust library MIT OR Apache-2.0. Static only.

## Reproduce

At repository root with work/ present, rustc 1.95.0, Python 3.12.3 and
GNU binutils 2.42, run

```sh
d=research/work-items/RE-008-node115-checked-selected-fold/vote-collector
python3 "$d/replay.py" >work/collector.log
diff -u "$d/offline.log" work/collector.log
```

[replay.py](replay.py) imports the vote-cleanup staticlib harness and
vote-inputs FDE verifier. It makes the checked policy module private
and projects references before copied() in a temporary copy of votes.rs.
PIC keeps driftsort indirect while the private policy call is direct.
Eight additional scalar vector users constrain shared reserve codegen.
These are build hypotheses. No auxiliary function counts toward the
comparison. No registry dependencies, target code execution or input
bytes used in compilation. Five codegen units, ThinLTO import limit 70,
checked arithmetic and two identical combined base objects.

## Evidence

Change types: non-ui

Proof of change: vote-cleanup stopped at a 424-byte collector and
node115-dcopy-3dd4ec0 left two different iterator referents from
approvedBuilders. At 0x36875b1 the first set is collected before
the policy call at 0x36875bc. Its collector calls Vec specialization
at 0x451db9a. The first and subsequent tree steps at 0x3dd4f1f and
0x3dd50d3 both bind to the same compiled 539-byte iterator for
20-byte addresses and a three-u32 value model. This distinguishes
the two calls from 0x2f07b70. The 32-byte row stride and value
alignment constrain the model without establishing the value type.

At 0x451dc84 the count compares against 21. Insertion sort calls
memcmp through 0x64dfb50, larger inputs use driftsort through
0x64e9420. The vector growth call at 0x3dd514d passes alignment 1
and size 20. The comparison follows the actual relocation symbols
to the reserve and insertion sort bodies as well as the iterator.

| ELF VA | raw equal | outside fields | resolved |
|---|---:|---:|---:|
| 0x36874e0 | 522 | 516 | 548/548 |
| 0x451db50 | 389 | 389 | 425/425 |
| 0x3dd4ec0 | 785 | 784 | 816/816 |
| 0x37c6000 | 523 | 523 | 539/539 |
| 0x43bd910 | 130 | 130 | 142/142 |
| 0x436ebb0 | 234 | 234 | 238/238 |
| 0x392ea10 | 821 | 821 | 845/845 |
| 0x3935fe0 | 706 | 706 | 730/730 |
| 0x37cd3f0 | 292 | 292 | 316/316 |
| 0x35c1da0 | 202 | 202 | 202/202 |
| 0x34affe0 | 11 | 11 | 19/19 |

Runtime logs: [offline.log](offline.log) includes hashes, complete FDEs,
bytes, symbol bindings, dynamic slots and controls. Text offsets subtract
4096, Location offsets subtract 8192. Only the 53 four-byte fields
are placed as destination minus field VA minus four. No other masks.
[negative.log](negative.log) preserves the failed vector trial with
the original dereference inside map and only u16/u32/u64 auxiliary
users. Despite equal length, the stack allocation at +0xd differs
(0xa8 versus 0x88). Both inputs varied so no unique source inference.

Test results: 4,820 resolved bytes, 11 entry and 53 field flips rejected,
both alternate iterator substitutions rejected. Three iterator/cleanup
Locations and the NoVoter diagnostic match. Five independent host tests
pass. Target digest rechecked. Initial checkout make verify failed on
the perp_trade_limits.rs packet hash and catalogue-check failed at
byte_progress.py:390 on unpinned comparison evidence.

## Limits and controller handoff

Refine node115-dcopy-3dd4ec0 with the vote key specialization and two
resolved iterator sites. No additional registration or gate. This build
still has 297 versus 304 bytes for policy, 2121 versus 1713 for bulk_push
and 399 versus 233 for finish_grow. Driftsort body, allocator, unwind
tables and whole consensus identity remain open. Next bind finish_grow
with the four observed allocation and reallocation slots.
