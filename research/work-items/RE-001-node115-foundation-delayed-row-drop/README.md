# RE-001 #3906 · The delayed row destructor reached by both JSON visitors

Foundation / rust-core. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Follow-up to the [delayed pair](../RE-001-node115-foundation-json-delayed-pair).
Why did the caller-local cleanup measure only 165 bytes?

## Observations

The .text FDE spans [0x36cd9e0,0x36cdaa3) in ELF virtual addresses.
Sequence visitor 0x376c220 calls it at 0x376c408, map visitor 0x3743b70
at 0x3743e65. The pair holds the capacity, buffer pointer and length
at +16, +24 and +32. The loop passes element+16 and advances by 328
at +0x26. The unwind loop advances at +0x85. Both call 0x3d8e910.
The zero-length test precedes the first call. Capacity zero bypasses
deallocation. The normal and exceptional paths both use 0x64df4a0.

## Experiment and controls

[vector.rs](vector.rs) adapts the MIT delayed probe in
[json-book-pairs](../RE-001-node115-foundation-json-book-pairs/delayed).
The earlier Action drop hook ignored its argument. The local pair
cleanup kept both calls but eliminated both advances. Passing the
reference to black_box inside the opaque hook restores both advances.
Both visitors' relocation symbols now select the same qualifying
195-byte function in their own compilation unit. Their own code bytes
stay unchanged. The hook still measures only 61 bytes against 4365 at
0x3d8e910. The field model establishes the call boundary only.

Both callers remain short by one byte (525/526 and 798/799). Their
RawVec growth calls at relocation offsets +0xfd and +0x1a0 are direct.
Target calls use GOT slot 0x64e64f8 resolving to 0x43bbc60. The external
family_b model qualifies at both callers (474 and 730 raw), with the
GOT references present, but the selected cleanup measures 209 bytes.
A single build reproducing all three functions remains open.

Two clean builds agree on all 16 local objects. The existing placement
qualifies at 173/195 raw and 171/171 outside six four-byte PLT32 and
GOTPCREL fields with addend -4. [census.json](census.json) records the
fields and LSDA. Replay compares CIE and FDE outside the personality,
CIE reference, initial PC and LSDA pointer. It checks personality and
LSDA separately. Shift and opcode corruption fail. Each displacement
mutation passes the byte mask and fails the destination check.

No new distinct body hash. The [previous layout probe](../RE-001-node115-foundation-struct-vec-drop-variants)
owns five other placements. 0x3d54010 and 0x452bd10 share all six
destinations. At 0x484ea90, 0x57d6cd0 and 0x5945590 the calls instead
reach 0x5b1d0f0. See [offline.log](offline.log). Type uniqueness,
the complete Action destructor and linked identity remain open.

## Existing registration

At 8310eb9258 the top-level byte registry already includes
`node115-i3929-hse-36cd9e0` from
[the earlier packet](../RE-002-node115-tokio-vec-container-probes)
using a stand-in vector layout. The initial shard-only lookup missed this
entry. The overlap check caught it before commit. Replay checks the
same extent, target digest and compiled body hash against that packet.
This comparison adds the caller and field evidence above. No new
window or additional bytes are counted.

## Reproduce

Linux x86-64, repository root, fresh outputs. rustc 1.95.0, opt-level
3, ThinLTO, 16 units, overflow checks and v0 symbols. Locked offline
dependencies, Python 3.12 with assertions, Capstone 5, pyelftools,
GNU c++filt. Static only.

```bash
delay=research/work-items/RE-001-node115-foundation-json-delayed-action-rows
vec=research/work-items/RE-001-node115-foundation-json-book-pairs/delayed
y=research/work-items/RE-001-node115-foundation-delayed-row-drop
for i in a b; do
  bash "$delay/build.sh" work/delay74$i
  bash "$y/build.sh" work/dvr74$i work/delay74$i
done
bash "$vec/build.sh" work/dv74a work/delay74a
bash "$vec/build.sh" work/dv74c work/delay74a control
python3 -B "$y/rebuild.py" work/dvr74{a,b} work/dv74{a,c} >work/dvrr74.log
cmp "$y/offline.log" work/dvrr74.log
(cd "$y" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$y" --verify
```

First capture uses rebuild.py --write only. Keep the existing registration.
