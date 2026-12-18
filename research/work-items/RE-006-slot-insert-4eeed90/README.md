# RE-006 #3915 · Does IndexMap::insert_full explain the order-slot update?

Orderbook dependency, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, reference 0c6e1315a4. The complete
0x4eeed90..0x4eef13b FDE fails the byte comparison. No registration or
gate change. This packet identifies the compiler layout difference and
checks the new-key and overwrite paths against independently built Rust.

## Observations

The [four insert-order callers](../RE-006-node115-twin-caller-index-use/)
forward their slab slot in RCX at 0x5903fcc, 0x5908237, 0x590bd2c and
0x590ff97. These are previously established xrefs outside this build.
The [prior analysis](../RE-006-node115-forward-callee-index-use/) tracks
that value to the two stores. The target spills it to [rsp+0x10].
The 24-byte entry at position i contains the mixed hash, key and slot.
The table bucket stores i at 0x4eeef34. A miss appends the slot at
0x4eef00a and returns i and tag zero. A hit replaces the slot at
0x4eef042 and returns i, tag one and the old value. The entry array
and length are at map+8 and map+16. Only the NOP at +0xc8 is unreachable
from the entry in the direct control flow.

[insert.rs](insert.rs) uses the single-u64 hasher from the
[lookup and removal probe](../RE-006-slot-map-4e37a10/). The multiply
by 0xf1357aea2e62a9c5 wraps before a 20-bit left rotation. The Rust
model infers an IndexMap from u64 to usize. Its insertion first tries
to synchronize full entry storage to table capacity. It caps this
estimate at 0x555555555555555 entries. When the additional capacity
exceeds one, try_reserve_exact can avoid the one-entry reserve_exact
fallback. The final Vec push checks capacity again at +0x24a.
The hit arm bypasses this entry growth. These are static observations
and inferences about this specialization. No original type name,
runtime reachability of the final growth call or allocation outcome
is assumed.

## Implementation and comparison

[insert.py](insert.py) builds the vendored equivalent 1.0.3, hashbrown
0.15.2 and IndexMap 2.10.0 sources with rustc 1.95.0 and no Cargo graph.
The extra Vec reserve roots encourage separate reserve symbols for
multiple element sizes. They model a compilation context only. The object
has 948 bytes against 939. At unchanged offsets in the first 939 bytes,
354 differ raw and 348 after placement. Both fail the extent test.
[offline.log](offline.log) preserves the unplaced text and frame, RELA
records, all mismatches, endpoints and controls. No byte masks.

At +0x24d the object has a six-byte JE to +0x2d3. The target has a
two-byte JNE to +0x264. Equality takes the same six instructions through
the grow_one call, at object +0x2d3..+0x2e8 and target +0x24f..+0x264.
The object's five-byte JMP at +0x2e8 rejoins at +0x253. The target falls
through. The append, overwrite and epilogue region moves by +17 bytes
from object to target. The rehash and panic region moves by -9.
All 228 target instructions correspond bijectively to 228 of 229
object instructions. The checker tests both outcomes of the inverted
branch, the extra jump, ordinary branch opcodes and mapped destinations,
fallthroughs, RIP-relative endpoints and every other instruction byte.
It never rewrites block order. The CIE agrees. The FDE range and
DW_CFA_advance_loc2 before stack restoration differ by 9 and 17 bytes
respectively. Other CFI instructions agree. Neither has an LSDA.

The 26 four-byte relocations use S-4-P with fixed #115 destinations.
Eleven PC32 references resolve to matching panic Locations including
the remapped vendor paths, line and column. Eleven panic GOT references
resolve to bounds, addition and subtraction failure handlers. The other
four calls resolve as follows. Helper sizes show a separate build gap.

| Rust symbol | Target VA | Via | Object bytes | Target bytes |
|---|---|---|---:|---:|
| try_reserve_exact | 0x5963980 | PLT32 | 123 | 138 |
| reserve_exact | 0x5963800 | PLT32 | 35 | 128 |
| grow_one | 0x43bbf00 | GOT 0x64e6258 | 38 | 100 |
| reserve_rehash | 0x3ed9150 | GOT 0x64e6260 | 1927 | 1953 |

The four targets have independent equal windows checked by address,
digest and length in the catalogue. This probe cannot reproduce those
bodies in the same build. No vtable dispatch occurs here.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33, rustc +1.95.0 and work/ available, run

```sh
p=research/work-items/RE-006-slot-insert-4eeed90
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/insert.py" >work/insert-rebuild.log
cmp "$p/offline.log" work/insert-rebuild.log
```

The verifier builds twice with edition 2021, -O, overflow checks,
one codegen unit and probe inline threshold 50. It hashes each library's
sorted src/**/*.rs contents concatenated in path order. No probe or node
execution. It rejects each of 948 low-bit changes independently, two
truncations, two wrong growth slots, eleven wrong paths and changed CFI.
The original compiler context, full caller set, panic bodies and component
identity remain open. Next isolate which optimization places the cold
grow_one block before the append while retaining both reserve calls.
