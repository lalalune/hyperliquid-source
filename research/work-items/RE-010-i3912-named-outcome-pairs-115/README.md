# RE-010 #3912 · Distinguishing the namedOutcomes writers

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7ba10011dc1. Offline Rust compilation and static ELF analysis only.

## What distinguishes the two models?

Both models reproduce the two RegisterQuestion parents outside their
relocation fields. The [earlier encoder](../RE-007-i3920-dex-registry-outcome-encoders/)
included a second pair for side names. We tested this width by replacing
a vector of two-string tuple structs with a vector of pairs of those
structs in the [sibling model](../RE-010-dex-named-outcomes/questions.rs).
The new test follows each parent object's own relocation to its child,
then compares the complete definitions of the helpers called there.

| Parent + rel32 field | Child FDE | #115 bytes | 48-byte rows | 96-byte rows |
| --- | --- | ---: | ---: | ---: |
| 0x44bfe10 +460 | 0x419a670..0x419aa96 | 1,062 | 1,152 | 728 |
| 0x44bfa30 +575 | 0x419c5c0..0x419ca45 | 1,157 | 1,180 | 728 and 915 |

Addresses are ELF VAs with exclusive ends. Two objects fit the owned
parent in each build. The checker retains both alternatives. Only the
48-byte model has all eight static string calls per child. Each pair
loads pointer and size at +8/+16 and +32/+40 from one row. The object
also uses offsets relative to a cursor advanced by 48 bytes. A check
against 2 follows each write. All 16 single-byte changes to the two
target writers' result checks are rejected.

## Evidence from the callees

Both targets read the vector at +8/+16, test the upper count word and
have a 128-byte allocation path. The call at 0x44bfc6e reaches the
owned writer. Its four two-element markers are inline stores of 0x92.
The [fallible writer](../RE-005-i3912-compiled-419a670-115/) uses one
such store and three calls to the array writer in addition to the
outer count. Both have a checked increment that branches to the
overflow Location at 0x6481ff8. The target and object filename
relocations resolve to encode.rs line 525 column 17 with different
path prefixes and lengths. These are static paths, including the
case above u32::MAX. No such input was allocated.

| Helper FDE start | Fallible sites | Owned sites | Raw equal / size | Equal outside RELA |
| --- | ---: | ---: | ---: | ---: |
| 0x3d50270 array length | 4 | 0 | 693/713 | 685 |
| 0x3d50540 array length | 0 | 1 | 280/291 | 275 |
| 0x41c6110 fallible string | 6 | 0 | 1,226/1,270 | 1,214 |
| 0x41c6610 Vec string | 2 | 8 | 506/532 | 500 |
| 0x43bd910 reserve | 1 | 4 | 130/142 | 130 |
| 0x41acea0 sequence end | 1 | 0 | 416/446 | 414 |
| 0x41acd70 sequence end | 0 | 1 | 271/298 | 270 |

The two parents, their map-length helper at 0x3d4f6d0 and these seven
helpers have 5,585 raw equal bytes out of 5,939. All 5,543 bytes outside
99 four-byte object relocation fields agree. The check rejects omitting
any one field and changing any entry byte in those ten comparisons.
[offline.log](offline.log) retains the raw differences. Each child's
22 external references agree in role and multiplicity. For the seven
helpers the mapping uses the compiled definitions. Other roles use
the literal, Location, PLT address and GOT destinations. Object field
labels in the log are corresponding target addresses, never patches.

## Limits

The 48-byte children are 90 and 23 bytes too long. For example, both
objects read configuration before the allocation, while the target
reads it after testing for allocation failure. The block order and stack
locations also differ. The parent integer calls still lead to different
bodies, 1,966 versus 626 bytes at 0x3d517e0 and 926 versus 901 bytes at
0x3d51450. Nominal types, allocator implementations, unwind equivalence
and the full child bodies remain open. No placements, owner rulings,
registry additions or gate changes.

## Replay

Run at the repository root with rustc 1.95.0 (59807616e), LLVM 22.1.2,
Python 3.14.10, Capstone 5.0.7 and pyelftools 0.33. Use fresh directories.
[build.sh](build.sh) uses the existing locked offline harness for serde
1.0.229, rmp-serde 1.3.0 and rmp 0.8.14. The model adds the allocator
and a main function to keep the generic methods reachable. The final
linker is disabled. Neither harness nor node runs.

~~~sh
p=research/work-items/RE-010-i3912-named-outcome-pairs-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/pairs-a work/pairs-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "$d" > "$d/result.log"
    cmp "$p/offline.log" "$d/result.log"
done
python3 -B -m unittest tests.test_dex_registry_outcome_encoders_115 tests.test_dex_registry_outcome_owners_115
~~~

Two fresh builds gave identical logs and the five related tests passed.
