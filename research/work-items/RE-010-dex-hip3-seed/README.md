# RE-010 #3920 · Does the boxed Hip3Schema seed propagate the same error?

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 16a103c42a. All addresses are ELF VAs, ends exclusive.
Static analysis of the second element of the copied-byte visitor.
No window registration or acceptance change.

## Evidence

The [visitor comparison](../RE-010-dex-hip3-visitor/) stops at a
36-byte difference in its +223 callee. Replaying the complete comparison
pins the call at 0x483998e and its PLT32 object symbol. The FDE at
0x4e17580..0x4e176c0 has record 0x130095c, CIE 0x103d604 and LSDA
0x37bc8c. The rustc STT_FUNC has the same 320-byte extent, 246 bytes
equal raw and 244/280 equal outside ten four-byte ELF relocation fields.
All ten fields reproduce at the recorded destinations. Every byte at
+0x90..+0xb4 (exclusive) differs after placement. CIE, padded CFI and
LSDA agree. This remains an unmatched helper.

* A null or exhausted iterator returns tag 9 and a null pointer.
  With another byte, the code advances the pointer before checking the
  count against usize::MAX. The overflow edge at +0x40 uses Location
  0x649cef8, serde_core/src/de/value.rs line 1096 column 17.
* Otherwise the call at +0x5a passes the byte and rsp+0x28 to
  0x549df20. This function zero extends sil for the unsigned input,
  adds eight to the output pointer and calls 0x4892290. At +109 it
  unconditionally materializes 0x8000000000000000 and writes that
  word at the original output address on normal return.
* The error constructor receives rsp+0x18 as the arguments pointer.
  Its low bit is zero, so the branch at 0x48922a5 falls through to
  format_inner via GOT 0x64df6e8. The return block at 0x48922f3 copies
  three words and writes tag 6. The 30-byte format at 0x44f07a
  contains `invalid type`. The zero-sized Expected table at 0x64a8db8
  selects 0x5616770, whose literal at 0x7d06df is `struct Hip3Schema`.
* Subtracting the sentinel from zero sets signed overflow. The jno at
  seed +0x66 falls through. The comparison at +0x8c sees 6, so the je
  also falls through. Thus the differing block is on the normal error
  return for **every byte value**. The allocation of 176 bytes in the block at +0xb9
  belongs to the other arm. This conclusion assumes normal returns
  and valid iterator and output storage.

## Implementation and comparison

[verify.py](verify.py) traces individual byte origins through both
decoded blocks, starting with 32 independent labels at rsp+0x30. It
checks the common spill sequence too. With disjoint stack and result
storage each schedule returns the original result address through rdi
and the common mov rax,rdi. Store offsets and widths in order are

| Body | First | Second | Third | Fourth | Fifth |
|---|---|---|---|---|---|
| Compiled | 0/1 | 1/4 | 4/4 | 8/8 | 16/16 |
| #115 | 4/4 | 1/4 | 16/16 | 0/1 | 8/8 |

The stores at +1 and +4 overlap by one byte. Both write source byte
4 there. All 32 output positions have the same origins, including
padding whose value is unknown. The diagnostic compares only the
returned bytes and pointer. Temporary registers and intermediate
stores differ. No instruction is reordered or masked for byte credit.

The [report](records.json) keeps whole-body hashes, actual object
relocations, raw and fixed differences, unwind records, data and site
placements. Of 16 distinct FDEs below the original visitor, 11 qualify
(1,620/1,875 raw and 1,603/1,603 fixed), including one raw match
at 0x57a6f70. Four more mismatches occur below the qualifying 351-byte
schema drop at 0x4df44d0. At +183 the 938-byte tree iterator differs
at 766 fixed bytes. At +228, +240 and +333 the respective object and
target lengths are 206/985, 278/632 and 109/108. Their addresses in the
drop placement do not establish matching referents. The unwind checks
cover the eleven matches and the seed. Placements use observed bases.

Both copies reject changes to exhaustion, count overflow, the tag guard,
a store displacement, the sentinel and the custom tag. The visitor
replay also checks omitted fields, caller redirection and TLS changes.
See [offline.log](offline.log) for the exact differing blocks.

## Typed tree cleanup

A second probe [drop.rs](drop.rs) uses the same batch 10 types and
allocator with three codegen units. Taking iterator consumers and drop
addresses keeps these functions visible. This follows the
[tree values experiment](../RE-001-node115-alt-l1map-tree-values/)
and tests the actual schema field types. The [cap tree](../RE-010-dex-cap-tree/)
already qualified the scalar iterator. This build produces all three
together. They have identical field offsets and different fixed bytes.

| Caller and rel32 field offsets | Target | Inferred type or operation | Raw | Fixed |
|---|---|---|---|---|
| 0x4df44d0 +183 | 0x51db960 | usize to u64 iterator | 906/938 | 906/906 |
| 0x524cbb0 +105, +168 | 0x51e4170 | Hip3DeployAction to BTreeSet of User iterator | 906/938 | 906/906 |
| 0x5859b30 +295, +487 | 0x51dc470 | User set iterator | 906/938 | 906/906 |
| 0x5859b30 +608 | 0x57dfa10 | deque Dropper for action and set rows | 262/276 | 260/260 |
| 0x5859b30 +557, +589 | 0x5242510 | User set cleanup | 135/139 | 135/135 |

The five complete FDEs pass CIE, CFI and applicable LSDA comparisons.
All 29 placements reproduce the full bodies. The three iterators
reference the same two navigate.rs Locations and slots 0x64df4a0 and
0x64df830. All six wrong iterator assignments fail with 40 or 76 fixed
differences. In contrast, the scalar map destructor has identical
unplaced bytes to the 139-byte set cleanup. Its +119 edge names the
scalar iterator, whereas the node calls the User set iterator. The
Dropper also names the latter at +183 and the matching cleanup at +253.
These are independent comparisons of existing windows. The 938-byte
scalar comparison supersedes no result in the first build. The three
mismatching parent bodies above remain unqualified in that build.

## Completing both sub-deployer cleanup arms

[constructor.rs](constructor.rs) keeps the map constructor
L1Map::<Hip3DeployAction, BTreeSet<User>>::from_unique_rows visible
with a User set consumer and drop addresses. A separate compilation
with the same three-unit settings eliminates the remaining three
extent mismatches of the visitor build. The earlier results stay in
the report. The inferred roles come from these compiled symbols and
the shared edges, subject to layout-equivalent types.

| Schema drop field | Target interval | Operation | Raw | Fixed |
|---|---|---|---|---|
| +333 | 0x4dfe280..0x4dfe2ec | map cleanup on unwind | 90/108 | 88/88 |
| +228 | 0x524cbb0..0x524cf89 | large tree drop | 961/985 | 961/961 |
| +240 | 0x5859b30..0x5859da8 | small deque drop | 600/632 | 596/596 |

The +26 and +34 calls of the 108-byte cleanup name the two other
specializations. Their calls in turn select the two different iterator
types above. The verifier checks all 20 new placements and follows
both arms through their typed object references. The four overlapping
functions have identical unplaced hashes in both three-unit builds.
Counting each address once, these two probes explain eight complete
FDEs with 4,766/4,954 raw bytes and 4,758/4,758 outside fields.
All eight satisfy placement, CIE, CFI and applicable LSDA comparisons.
These checks refine the registered layout witnesses. No added byte
credit. The constructor itself is a compilation input only.

## Reproduce

Use Linux x86-64, Python 3, pyelftools 0.33, Capstone 5.0.7, rustc
1.95.0 and two fresh directories. Run from the repository root

~~~sh
p=research/work-items/RE-010-dex-hip3-seed
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/hip-seed-a work/hip-seed-b; do
    python3 -B "$p/verify.py" "$d" --build >"$d.log"
    cmp "$p/offline.log" "$d.log"
done
~~~

Omit --build for existing builds. Use --write on an existing build to
regenerate the report. Both clean builds reproduced the original visitor
packet, this report and log. The MIT batch 10 Rust model and lockfile
are unchanged. The visitor driver uses offline locked release, five jobs,
64 library codegen units, checked overflow, ThinLTO, import limit 70,
v0 symbols, saved objects and serde_core and hashbrown remaps.
Each replay additionally builds drop.rs and constructor.rs separately
with the same rustc, opt-level
3, checked overflow, three units and v0 symbols, using the locked
rlibs from the visitor build. The exact rustc invocation is in iterators(). No probe
or captured program runs. The inferred types, allocator and formatting
internals, deeper placements, full denominator and original link graph
remain open. Next seek a single build that keeps the seed error copy in target
order while preserving the matched cleanup and iterator edges.
