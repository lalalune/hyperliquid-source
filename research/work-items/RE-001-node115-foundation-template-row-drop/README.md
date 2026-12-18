# RE-001 #3906 · Template rows on the JSON and MessagePack unwind paths

Foundation / rust-core. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 669267a1a0. Which of the 40-byte pair helpers does this
vector use if a template destructor unwinds?

## Evidence

The complete .text FDE spans [0x36d3410,0x36d34f1) in ELF VAs.
Both registered visitors call all three destructors directly.

| Visitor | Vector call | Template call | Pair call |
|---|---|---|---|
| MessagePack 0x3762090 | +0x4e1 | +0x42e | +0x50f |
| JSON 0x376d1b0 | +0x26a | +0x13e | +0x22f |

At +0x19 the vector loads the allocator slot 0x64df4a0. At +0x43
it tests for the end of the loop before reading the leading capacity.
At +0x30 it passes the field at offset 24, advances by 152 and calls
0x3d94740. At +0x64 the allocation size is capacity times 152. The
landing pad calls 0x3d85db0 at +0xaf to finish the remaining pairs.

The [probe](template.rs) instantiates drop glue using TemplateId and
Template from [the existing MIT model](../RE-008-alt-oracle-hip3-template/harness/l/src/oracle_hip3.rs).
Both the 628-byte value (588 raw) and 40-byte pair (34 raw) qualify.
The latter names the same compiled value drop as the vector and jumps
to 0x3d94740. The other 40-byte helper 0x36d0f80 qualifies under the
same mask but jumps to 0x36dfb00. Field order matters. Reversing the
pair preserves its 152-byte size and changes the vector drop to 194 bytes.

## Comparison and limits

Two clean builds agree across all ten local objects. One 225-byte
STT_FUNC, 199 raw bytes equal and 197/197 outside seven four-byte
PLT32 and GOTPCREL fields with addend -4. [census.json](census.json)
records symbols, destinations, hashes and LSDA. Replay compares CFI
outside the personality, CIE reference, initial PC and LSDA pointer.
It separately checks the personality slot and exception table bytes.
It rejects a one-byte shift and an opcode mutation and detects every
individual displacement mutation by its changed binding.

This is an independent comparison of an existing placement.
The [layout packet](../RE-001-node115-alt-l1map-library) already has
seven bodies with this hash. At 0x3cf7fc0, 0x3d87f40 and 0x44df760
all destinations agree. At 0x4dedde0, 0x51b8600, 0x594cdc0 and
0x5b14870 the value and pair go to 0x5b251f0 and 0x5b113f0. All
seven are controls in [offline.log](offline.log). No additional
helper credit, source type uniqueness, recursive closure or linked
identity claim. No gate change. Next compare the two calls to the
inner tree cursor 0x3904070 in the named Template drop.

## Existing registration

At 8310eb9258 the top-level byte registry already includes
`node115-i3929-hse2-36d3410` from
[the earlier packet](../RE-002-i3929-harness-same-extent-wave2)
using an indexmap Bucket instantiation. The initial shard-only lookup missed this
entry. The overlap check caught it before commit. Replay checks the
same extent, target digest and compiled body hash against that packet.
This comparison adds the caller and field evidence above. No new
window or additional bytes are counted.

## Reproduce

From repository root with fresh output directories. Linux x86-64,
rustc 1.95.0, opt-level 3, ThinLTO, 16 requested units, overflow checks
and v0 symbols. Python 3.12 with assertions, Capstone 5, pyelftools
and GNU c++filt. The previous packet supplies the locked offline
dependencies. Neither the capture nor the compiled program runs.

```bash
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
z=research/work-items/RE-001-node115-foundation-template-row-drop
for i in a b; do
  bash "$base/build.sh" work/deps74$i
  bash "$z/build.sh" work/tp74$i work/deps74$i
done
bash "$z/build.sh" work/tp74c work/deps74a control
python3 -B "$z/rebuild.py" work/tp74{a,b,c} >work/tpcap74.log
cmp "$z/offline.log" work/tpcap74.log
(cd "$z" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$z" --verify
```

First capture uses rebuild.py --write only. Keep the existing registration.
