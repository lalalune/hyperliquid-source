# RE-001 #3914 · AgentTracker cleanup at 0x3029af0 and 0x4875f20

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
L1-shared investigation from the reader at 918acde7ba, based on the [copied-byte probe](../RE-001-agent-seq-180fd00/)
and [pending-agent pruning](../RE-001-node115-l1shared-low-pending-prune/).
The new compiler-generated drop is allocated to foundation with dependency rust-core. No additional L1 credit or gate change.

## Evidence

The [previous default probe](../RE-001-node115-agent-map-default/) reproduced
the dispatcher and visitor together but had a 1,194-byte drop. In the
copied-byte probe the drop is 1,182 bytes. Both use a single pair as the
pending-removal value. At ELF VA 0x3029df1 the target adds eight to the
pending bucket base. The loop at 0x3029e00 checks for exhaustion before
the call at 0x3029e0d. At 0x3029e06 it advances by 56, and 0x3029e1f
multiplies capacity by 56 for the release. Both normal and cleanup paths
call the nested tree destructor at 0x392ffe0.

The pruning reconstruction independently observes the same bucket stride
and address followed by timestamp. Replace the probe's pending value with
BTreeSet of (Address, Time). This fits the two observations and the drop
comparison. The ordering rule and exact source declaration remain inferred.
The existing outer decoder matches alone cannot determine the element layout.

The second probe keeps the ordered set and changes how the extra-agent
list is released. [owner.rs](owner.rs) takes ownership of a real Vec via
into_raw_parts. A private owner drops the initialized slice and then
releases its allocation at length zero. It has no public field constructor
or Clone. Its safety depends on the allocation coming from the same Vec
type, the stored length remaining unchanged and the storage being freed
once. If element destruction panics, storage may leak. This is a static
comparison probe only. It models the saved pointer and late capacity read
in the shorter loop. The node's use of a custom owner is unproved.

## Implementation and comparison

Two independent builds agree on the complete post-ThinLTO STT_FUNC
bodies of each probe and their comparisons with the decoded #115 FDEs. Source section
relocations and target calls connect each dispatcher to its visitor and drop. The call
sites in 0x315a860 are 0x315ba4b, 0x315ca54 and 0x315d89d. The sites in
0x4a92560 are 0x4a9374b, 0x4a94754 and 0x4a9559d. The dispatcher
at 0x1a59020 also calls the shorter drop body at 0x18a1ab0. This latter
edge is target-only. The new build does not reproduce that dispatcher.

| FDE, exclusive end | Bytes | Raw equal | Equal outside fields | LSDA bytes |
| --- | ---: | ---: | ---: | ---: |
| [0x3029af0,0x3029feb) | 1275 | 1107 | 1103 | 76 |
| [0x315a860,0x315de02) | 13730 | 13005 | 12966 | 420 |
| [0x2f94e10,0x2f959ff) | 3055 | 2791 | 2781 | 148 |
| [0x4875f20,0x487640b) | 1259 | 1091 | 1087 | 76 |
| [0x4a92560,0x4a95b02) | 13730 | 13004 | 12966 | 420 |
| [0x47e7620,0x47e81f2) | 3026 | 2768 | 2752 | 148 |
| [0x18a1ab0,0x18a1f9b) | 1259 | 1091 | 1087 | 76 |

Two more calls resolve the other cleanup discrepancies reported in
the earlier 0x1a59020 packet. At 0x1a5c696 the 300-byte callee
0x188bfc0 matches the pending set map drop (256 raw, 252 outside
fields). The earlier main-agent label described the source operand
of the single-pair probe and should not be used for target attribution.
Calls at 0x1a59469 and 0x1a5a8ae lead to 0x1891110, matching the
328-byte optional pending map drop (282 raw, 280 outside fields).
Each has a matching 40-byte exception table and two calls to 0x246fa80.
These are separate object comparisons. They do not establish the whole
dispatcher and all callees together.

Only 0x3029af0 is registered by this packet. The independent
[ABCI root build](../RE-009-abci-agent-drop/) at b0ba849db4 had already
registered 0x4875f20 by integration time. The full 1,259-byte object body
here equals its saved bytes, checked directly on replay. The reader,
visitor and 0x18a1ab0 copy also earn no additional credit.

The checker compares the FDE instruction bytes and complete exception
tables. Each dispatcher retains all five jump tables. Each drop has 43
four-byte PC32, PLT32 and GOTPCREL fields with addend -4, including
hashbrown Locations at 2489:9 and 169:43. Each visitor additionally
uses two checked GOTTPOFF IE to LE relaxations. [census.json](census.json)
records differences, binding targets, hashes, exact call bytes and frames.
Changing the entry, either stride, or either nested call opcode fails.
Omitting either tree relocation fails. A shifted displacement does not
resolve to the tree drop. The plain-pair control fails the extent check.

For each drop, seven of eight distinct internal direct helpers
match outside relocation fields. Each 849-byte tree drop at 0x392ffe0 or
0x5246b60 differs at 14 unmasked bytes. The moves
of RBX to RDI and zero to EAX are reversed at +67 and +500. This also
occurs in the [validator set probe](../RE-001-node115-staking-validator-set-json/).
No instruction reordering is masked. Transitive helpers, data, vtables,
allocator and production linkage remain open. The tree drops have layout-based comparisons in
[sysroot imports](../RE-002-node115-sysroot-imports-link/) and
[Location ordering](../RE-002-node115-location-order-link/).
The concrete pending probes still differ. The [nested reader](../RE-001-agent-time-49b6ea0/) checks the key order.
Next compare the inner sequence visitors at 0x4ed9ac0 and 0x4ed80f0.

## Reader and cleanup edges

The direct calls distinguish the five map readers even though each has
a 2,433-byte body. Both the object symbol and the target displacement
select the pending specialization. The two paths are

- 0x315a860 → 0x331edb0 → 0x3013a40 → 0x392ffe0
- 0x4a92560 → 0x4adde80 → 0x48608f0 → 0x5246b60

Each dispatcher calls its pending reader twice. Each pending reader
has three calls to the same 300-byte map cleanup reached from the
dispatcher. Each cleanup has two calls to the tree destructor also
reached from the enclosing AgentTracker drop. [offline.log](offline.log)
gives the fourteen call VAs and bytes. The map reader and cleanup
exception tables match at 52 and 40 bytes respectively. The
[earlier token-set experiment](../RE-001-node115-l1-user-inserts/)
matched the upper insertion using a different type. The surrounding
AgentTracker fields and the pending tree cleanup support this more
specific interpretation. They do not independently establish the
inner tuple wire format or ordering.

| Caller | Qualified internal direct helpers | Distinct destinations |
| --- | ---: | ---: |
| 0x315a860 | 31 | 33 |
| 0x2f94e10 | 14 | 14 |
| 0x4a92560 | 33 | 33 |
| 0x47e7620 | 14 | 14 |

Each dispatcher and visitor share eight destinations. For each set of
39, the script checks full FDE instruction bytes, including padding,
and all 14 associated exception tables. No CIE address or personality
binding claim. The direct comparison uses the complete compiled symbol,
masks only its relocation fields with the visitor TLS relaxation as
above, and excludes the external unwind resume. The metadata records
the field offsets, kinds and addends. Operand checks classify references
and check jump table labels. They do not prove every nested callee or
data address. The two failures are the Error drop at 0x30273d0 and the
Result drop at 0x30030e0. At +25 and +37, respectively, the probe loads
RDI from [RDI+8] or [RDI+16]. The target adds the offset to RDI. The
checker preserves these two instruction differences. No caller or
helper earns a second registration.

## Reproduce

From repository root with rustc and Cargo 1.95.0 on Linux x86-64,
Python 3.12.3 and pyelftools 0.33. The previous packet supplies the
offline locked state dependencies and the driver. The new script builds
the changed Rust library at opt-level 3 with overflow checks and eight
codegen units. ThinLTO uses two driver units and linker true. No captured
code runs. Use fresh work names or reuse completed prior builds.

```sh
P=research/work-items/RE-001-agent-seq-180fd00
D=research/work-items/RE-001-agent-pending-3029af0
for label in l1visit84a l1visit84b; do
    bash "$P/build.sh" "$label"
    bash "$D/build.sh" "$label"
done
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" work/l1visit84a work/l1visit84b >work/drop84.log
cmp "$D/offline.log" work/drop84.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$D" --verify
readelf -Wwf artifacts/node/115/hl-node | grep -E 'pc=000000000(3029af0|4875f20|18a1ab0)'
objdump -d -Mintel --start-address=0x3029af0 --stop-address=0x3029feb artifacts/node/115/hl-node
```

Regenerate with --write on verify.py, refresh the manifest and use
--register on census.py, then make catalogue with the packet staged.

## Registration (2026-12-22)

Main registered 0x3029af0 first, from
[RE-001-node115-p05-state-drops](../RE-001-node115-p05-state-drops/).
This packet adds no window. It stays because the AgentTracker JSON and
sequence-time builds start from its probe.
