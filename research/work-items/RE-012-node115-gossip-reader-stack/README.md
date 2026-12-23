# RE-012 #3927 | How does the gossip reader avoid dropping a child twice on unwind?

Component node-runtime. Static Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 32fb1a5a98. Both ELF virtual address ranges are set C private
callees in the [inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv).
Names are inferred. No gate change.

## Observations

The poll [0x5a806f0,0x5a81584) dispatches through three adjacent
four-entry tables of signed offsets from each table base. State 3 of
each of the first two reaches the next switch. The [census](census.json)
stores instructions, offsets, destinations and the caller hash.

| Table | Frame base | State byte | State 0 | State 3 | Drop call | Destination |
| --- | ---: | ---: | --- | --- | --- | --- |
| 0x939a44 | +0xa0 | +0x910 | 0x5a8074f | 0x5a80762 | 0x5a808b0 | 0x5a3bb70 |
| 0x939a54 | +0xb8 | +0x908 | 0x5a8078c | 0x5a807ad | 0x5a81554 | 0x5a49ac0 |
| 0x939a64 | +0x350 | +0x902 | 0x5a807dc | 0x5a80bc5 | 0x5a81544 | 0x5a49c40 |

At 0x5a81533 cleanup clears +0x901, writes 2 to +0x902 and calls
the deadline drop. It writes 2 through the pointer saved at RSP+0x28
before dropping the timed wrapper, then through RSP+0x20 before jumping
to 0x5a808ab for the reader. The saves at 0x5a80769 and 0x5a80727
identify +0x908 and +0x910. Each drop skips its active branch on 2.
This explains why that path can call all three wrappers. Other entries
into the cleanup chain can skip some earlier steps.

The poll LSDA contains 47 call-site entries. The three pairs of
state 1 and 2 destinations land at 0x5a808a8, 0x5a808a0 and 0x5a80891,
respectively, if they unwind. The first enters the reader cleanup.
The second jumps to 0x5a81551 to drop the timed wrapper first.
The third forms +0x350 and jumps to 0x5a81541 to drop the deadline
first. If one of these three drops itself unwinds, its action 1 landing
pad calls through 0x64df4c0 to 0x1680cab. The census decodes the
call-site tables, records action indices and checks these jumps.
It rejects truncation and out-of-frame ranges. It does not interpret
the personality routine or type table.

The reader [0x5a3bb70,0x5a3bcf4) requires byte +0x870 equal to 3.
It inlines the timed drop [0x5a49ac0,0x5a49c3f) at +0x18. Relative to
the timed argument the selector is +0x850. The actions below are
visible in both functions after accounting for that displacement.

* State 0 checks +0x289 for 3 and selects the transfer via +0x88.
* State 3 checks +0x84a. A nested 0 checks +0x511 for 3 and selects
  via +0x310. A nested 3 releases the timeout at +0x538 and clears
  +0x849, including on unwind.
* A transfer selector of 3 tail-jumps to the header destructor on
  selector+8. Value 5 calls the payload destructor on selector+0x40,
  frees the pointer at selector+0x20 if size at selector+0x18 is nonzero
  and clears selector+1. Other states skip this work.
* Both payload landing pads share one deallocator call. R15 selects
  +0x89 or +0x311. A zero size skips directly to the flag store also
  used for +0x849. Both resume sites target the same PLT entry.

## Interpretation and comparison

The [Rust model](src/lib.rs) awaits the same timed read inside an outer
reader. Two arguments and one saved word model the first 24 bytes.
The poll copies its second word to +0xb0 at 0x5a808d8. The read retains
opaque storage and a trivial decode callback. The literal, byte limit
and duration values come from the same poll. The deadline drop
0x5a49c40 is compared in [RE-001](../RE-001-i3929-state-specific-clear/).
Original types, decoding, other poll paths and runtime behavior remain open.

Two independent builds agree byte for byte for each of three objects.
The reader profile exposes the reader drop and lets Rust inline its
child. The timed profile also takes the address of the child drop.
This yields a 19-byte outlined reader, retained as a negative control.
The standard release pipeline gives a 407-byte timed body, with the
first fixed difference at +294 in exception cleanup. Running LLVM's
standard size and speed pipelines in sequence reproduces both complete
extents in their respective profiles. These are reproduction parameters.
A single object containing both matches has yet to be demonstrated.

| Body | Bytes | Raw equal | Outside relocations | Placed | LSDA bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Reader | 388 | 363 | 348/348 | 388 | 36 |
| Timed | 383 | 348 | 343/343 | 383 | 36 |

[bodies.bin](bodies.bin) concatenates unplaced STT_FUNC bodies in census
order. Each four-byte field has addend -4. No other masking is used.

| Reader offsets | Timed offsets | Relocation | Destination |
| --- | --- | --- | --- |
| 73, 132 | 84, 127 | PLT32 | header 0x5a47120 |
| 147 | 142 | PLT32 | timeout 0x5a45860 |
| 176, 237 | 171, 232 | PLT32 | payload 0x5a462f0 |
| 206, 267, 349 | 201, 262, 344 | GOTPCREL | sdallocx 0x64df4a0 → 0x635de30 |
| 362, 384 | 357, 379 | PLT32 | _Unwind_Resume 0x63f0a50 |

Both profiles also match the two transfers, timeout, sleep 0x5a423a0,
timer 0x5a52490 and handle 0x5a4f0e0 after placement. All six helpers
are supplemental only. Each comparison checks one complete target FDE,
decoded CFI and the object's LSDA bytes where present. Controls reject
one low-bit flip per byte, every destination shifted by one, shorter
and longer bodies and swapped header and payload calls. The comparison
leaves external Arc, timer entry, allocator, panic and unwinder internals,
CIE identity, vtables, other data and whole-ELF equivalence open.
Next trace the caller's transition from the timeout result into decode.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33 and rustc 1.95.0. Locked offline library builds use overflow checks,
one driver codegen unit and no LTO. Only static inspection is performed.

```sh
p=research/work-items/RE-012-node115-gossip-reader-stack
bash "$p/build.sh" work/stack-a
bash "$p/build.sh" work/stack-b
for opt in '' -O; do
    python3 -B $opt "$p/census.py" work/stack-a work/stack-b >work/stack-check
    cmp "$p/offline.log" work/stack-check
done
objdump -d -Mintel --start-address=0x5a3bb70 --stop-address=0x5a3bcf4 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a49ac0 --stop-address=0x5a49c3f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a806f0 --stop-address=0x5a81584 artifacts/node/115/hl-node
python3 -B -m pytest -q tests/test_register_census_delta.py tests/test_node_runtime_function_inventory_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To regenerate, add --write to the census command and save stdout as
offline.log. Run python3 -B "$p/register.py" once then make catalogue.
