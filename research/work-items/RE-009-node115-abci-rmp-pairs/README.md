# RE-009 #3923 · MessagePack writers under tem and staking_link_tracker

The two ABCI field adapters at 0x282e3a0 and 0x2ce8750 tail-call single-field
serializers. This packet compares the two complete callees on Linux x86-64
node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 17b489b508. All addresses are ELF VAs. No node execution.

## Observations

| Native interval | FDE | Parent key and jump | Nested key at VA | Raw equal | Equal outside RELA | Same-size FDEs matching |
|---|---|---|---|---|---|---|
| [0x25d9000, 0x25d92c5) | 0xd2b3c0 | tem 0x282e3dc | ntt 0x5f17c5 | 683/709 | 681/681 | 1/24 |
| [0x25d9350, 0x25d9618) | 0xd2b430 | staking_link_tracker 0x2ce878c | user_to_staking_link2 0x5f17c8 | 686/712 | 684/684 | 1/68 |

The parent fields were registered in RE-009-i3923-abci-relocations-wave2-115.
Each 92-byte parent references its key, calls 0x25e8750, and jumps at +0x3c.
Both children test byte [rdx+0xb]. The nonzero path appends 0x81, then
writes the key via 0x25e8750. The other path appends 0x91. Each path has
two capacity checks. Both use 0x231dc90 and 0x231e050 for growth and reserve.
After checking the high-bit sentinel the code constructs iterator state
and calls 0x224bd60 or 0x22120d0. The first outgoing call in each of those
FDEs goes to 0x25e7940, the array length encoder with markers 0x90, 0xdc
and 0xdd (RE-002-node115-rmp-encode-link).

## Implementation and controls

The model adapts the repository's MIT RE-009-node115-abci-owned-vec-l1map
iterator and field probes. It uses VecDeque or BTreeMap and serializes a
sequence of pairs. The strides are 152 and 41. Rust names, the key/value
split and BigVal's five demonstration fields are hypotheses for code generation.
They do not recover the nested schema. Separate rlibs isolate the iterator and
struct serializers. The consumer instantiates compact and named writers plus
a string root. These are probe boundaries, with no claim about original crate
names or the original number of compilation units.

The raw rustc STT_FUNC bodies in bodies.bin have offsets 0 and 709. Only
the seven four-byte ELF RELA fields per body are excluded from the
non-relocation comparison. One PC32 load addresses object data whose bytes
are checked against the key. Six PLT32 calls are checked by symbol role and
native destination. Each addend is -4. Applying the observed bindings gives
1,421/1,421 bytes equal. This checks consistency with those placements.
It does not independently recover the link map. CIE and CFA programs agree.
Neither body has an LSDA or personality. There are no vtable calls here.
The shorter 0x547d200 and 0x5363e30 variants from wave9, parents, and
shared children receive no credit here.

Changing collect_seq to collect_map produces identical unplaced wrapper
bytes but a different call symbol. The child array writer distinguishes
the two interpretations. Omitting the separate string root gives 707 and
710 bytes. Tests exercise empty, singleton, 15 and 16 entries, a wrapped
deque, both representations and both struct encodings. Named mode also
changes the nested value, so only the sequence header is shared between
modes. Replay flips one bit at each of 1,365 unmasked positions and redirects
each excluded operand in turn. The latter still pass the masked comparison
and fail the destination check.

## Reproduce

From the repository root, with the two harness lockfiles and cached crates,
run the following commands. Only the independent tests execute. Generated
objects and Cargo outputs stay under work/. run.sh and build.sh give the
exact flags for rustc 1.95.0, ThinLTO with four consumer units and two
LLVM threads, serde 1.0.229, rmp 0.8.14 and rmp-serde 1.3.0.

```sh
p=research/work-items/RE-009-node115-abci-rmp-pairs
bash "$p/run.sh" >work/pair-replay.log
diff -u "$p/offline.log" work/pair-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -Mintel -d --start-address=0x25d9000 --stop-address=0x25d92c5 artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x25d9350 --stop-address=0x25d9618 artifacts/node/115/hl-node
```

Replay checks two fresh builds, both alternate builds, and the recorded
census. The census stores frame data, digests, field offsets, call sites and
raw differences. For initial capture only, pass --write to run.sh and
redirect stdout to offline.log. Register once on the pre-change registry
with `bash "$p/register.sh"` and `make catalogue`.

## Open boundaries

The compiled growth and reserve helpers match outside relocation fields
(233 and 142 bytes). The compiled write_str spans 1,112 bytes against
1,184, and the sequence encoders span 1,509 against 1,440 and 2,663 against
2,104. Existing dependency packets compare those destinations separately.
This probe leaves transitive linkage, nested values and whole-ELF identity
open. No gate requested. Which value serializers account for the downstream
calls at 0x224c04f and 0x22125cb?
