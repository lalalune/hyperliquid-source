# RE-010 #3920 · DexMetadata optional state cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One complete rust-core dependency FDE under foundation from the dex-registry
call graph. Static disassembly, Rust compilation and object comparison only.

## Incoming edges and type evidence

Three [batch 4](../RE-007-node115-dex-registry-identity-batch-4/) DexMetadata
encoders use an out-of-line destructor when checking the default value
of ss. The matching encoders called it SettleState and used a placeholder
type. The compiled call fields at 0x549cea0 +102/+820, 0x549d300 +199/+909
and 0x549d760 +485/+1069 all resolve to 0x4e51e10. The replay checks the
pinned target bodies, the prior object symbol roles and six actual calls.

The first deque releases capacity times 22 bytes (5x, then x+4*5x, then
add x). The second map at +32 releases capacity times 16. A first word
of 0x8000000000000001 bypasses both drops. Each word equal to 2^63
selects the tree arm. [state.rs](state.rs) tests the later
[batch 12](../RE-007-node115-dex-registry-identity-batch-12/harness/l/src/dex.rs)
model of Option of Hip3StarState. The first map pairs a 20-byte user
with an optional pair of booleans. The second pairs two u64s. The
observations constrain layout and cleanup. They cannot distinguish
every source type with that layout.

## Comparison

0x4e51e10..0x4e51eb5 exclusive, FDE 0x130578c, CIE 0x103d604, LSDA
0x37e898. The unlinked [object body](bodies.bin) matches 139/165 raw
bytes and all 137 bytes outside seven four-byte ELF RELA fields.
The driver checks symbol roles, relative GOT entries, the unwind PLT,
and byte placement against the node. CFI and LSDA pass. Each single
field omission and an entry mutation fail qualification. Each altered
field passes masking but fails placement.

| Outgoing field offsets | Destination | Result |
|---|---|---|
| 57, 124 | 0x64df4a0 to 0x635de30 | sdallocx, allocator external |
| 68 | 0x5245d40 | first tree, 821/845 raw |
| 99 | 0x52448f0 | second tree tail call, 821/845 raw |
| 147 | 0x4e4d860 | remaining map on unwind, 32/39 raw |
| 155 | 0x63f0a50 | _Unwind_Resume via 0x64ee178 |
| 161 | 0x64df4c0 to 0x1680cab | panic_in_cleanup, 12/20 raw |

All four helpers also qualify and replay with recorded placements.
The +16 edge of the unwind map reuses the normal second tree symbol.
Both tree drops refer to navigate.rs line 600 column 48 via 0x64a36e8.
The cleanup panic string is at 0x46e9bd. The allocator, unwind runtime
and deeper panic callees remain outside this proof. These are target-derived
placements. No new coverage for helpers, callers, builds with other unit
counts or the distinct 394-byte [decoder form](../RE-010-dex-hip3-drops/)
at 0x44e3970. No gate change.

## Reproduce

From the root on Linux x86-64 with Rust 1.95.0 and pyelftools 0.33

~~~sh
p=research/work-items/RE-010-dex-hip3-option
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-hip3-option.log
cmp "$p/offline.log" work/dex-hip3-option.log
objdump -d -Mintel --start-address=0x4e51e10 --stop-address=0x4e51eb5 artifacts/node/115/hl-node
~~~

[census.py](census.py) uses the MIT [L1Map drop harness](../RE-001-node115-upper-l1map-drop-variants/harness/)
tree 68ab6714cb60fbb75950cf2d2664082b3968017d. In a temporary copy,
replace its size sweep with the four address-taken types in state.rs.
Use its locked offline dependencies with five jobs, release overflow checks,
ThinLTO, save-temps, v0 mangling and two codegen units. The 16-unit control
reproduced the outer body but each tree drop had 14 differing bytes outside
relocations. At +67 the object zeros eax before moving rbx into rdi. The
node reverses these instructions. No masking of instruction order.
See [offline.log](offline.log) and [census.json](census.json) for counts,
symbols, raw differences, helper offsets and unwind comparisons.
