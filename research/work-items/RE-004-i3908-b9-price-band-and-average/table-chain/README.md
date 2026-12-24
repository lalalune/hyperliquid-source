# RE-004 #3908 · Table selection through the default leverage caller

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c3bf8e689e5ae4b9d898ac53109ba8c9eaedb378. Static ELF VAs,
exclusive ends. Only synthetic Rust code runs.

## Reproduce

From repository root run
`bash research/work-items/RE-004-i3908-b9-price-band-and-average/table-chain/build.sh`.
The script authenticates the b9 packet and average-placement reader,
uses the existing MIT harness and locked offline build twice with
separate ThinLTO directories, compares the emitted objects and runs
the selection test. See result.log for versions, source and object hashes,
instructions, raw target bytes, RELA and controls. The vendored allocator
emits two cfg warnings.

## Evidence

The state-tier-placement harness ignored the table ID. Here table.rs
replaces that boundary in the temporary build. The lookup uses the same
PerpMeta as the caller. The custom map fits +48..80 immediately before
pdi and the built-in metadata occupies +88. The caller passes rsp+8 at
0x420ae04, calls through 0x64e6dc0 and loads rsp+24 at 0x420ae12.
That is exactly the pointer written by 0x3c43289 to output +16.
For IDs below 50 it is array + ID * 32. Otherwise 0x3c43272 takes
value +24 after either a tree hit or a 72-byte deque pair lookup.
The deque search symbol comes from the resolver's own PLT32 record.
The initializer model follows RE-007-node115-margin-resolver and
RE-012-i11361-built-in-margin-tables. Label ownership and the high
bytes of leverage are model choices. Only its low byte is consumed.

## Comparison and limits

The earlier isolated resolver placement inputs come from
RE-007-node115-margin-resolver. The caller witnesses come from
state-tier-placement. Check complete FDEs and compute S+A-P, including
two +8188 addends for the lazy state. No masks. Check location strings,
line/column data and raw vtable header separately. The first joint
trial with a public search wrapper had a 421-byte resolver. Direct
binary_search_by and evaluating metadata before the index yield 420.

| VA | Raw | Placed |
| --- | --- | --- |
| 0x42051d0 | 397/410 | 410/410 |
| 0x420adb0 | 397/409 | 409/409 |
| 0x3c43150 | 381/420 | 420/420 |
| 0x4556c50 | 283/283 | 283/283 |

One raw and three relocation-qualified functions. Reject 1,522
individual byte flips and 17 wrong displacements. Test 318 combinations
of map representation, mode and ID, plus six missing-ID panics.
ID zero gives empty storage and leverage 3. Built-in 49 shadows the
custom row. Custom 50 is empty, 87 selects 7 from 263 and u32::MAX
selects 20 from 21. These are synthetic layout probes.

Propose upgrading the existing resolver comparison at 0x3c43150.
Keep the deque specialization attributed to rust-alloc. No added
extent or gate. The state search still goes through a local forwarding
function mapped to 0x455cb20. Next eliminate that forwarding edge and
verify the actual referenced specialization. Lazy initialization, vtable
method identity, panic bodies and final linked layout remain open.
