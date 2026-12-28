# RE-001 #3925 · Where the vault-specific fields first appear

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF reads, no captured execution. Reviewed against `b8026f7b402`.

The [inventory replay](before.log) stopped on its comparison with
[effects.tsv](../RE-001-node115-ownership-rules/effects.tsv). The recorded
ten differences predate the December 27 readings. To check the eight changed
answers, [replay.py](replay.py) reads fresh frame bounds and decodes 21
complete bodies with Capstone. It checks both sides of the call or vtable
edges and the owner rule. [offline.log](offline.log) gives the instruction
addresses, targets, table addresses and source locations.

| Outer bodies | Bytes | Where the evidence resides |
| --- | ---: | --- |
| 0x1ed3f10, 0x40737f0 | 2,131 | The JSON readers reference vtables. The +24 slots resolve to 0x292dd30 and 0x44dc290, whose bodies name the adjacently tagged VaultRelationship enum. |
| 0x28bb610, 0x44a7ec0 | 1,282 | Two separate readers under each JSON reader address the D and U slice pairs at 0x643e0e0 or 0x648a598. Both direct locations of each outer body are in serde_json. |
| 0x2248b10, 0x413fd30, 0x52962f0 | 11,083 | Each sequence writer calls two row writers five and three times. The inner writers contain n, s and m. The only direct data destination of each outer body is the rmp-serde encode.rs location at 525:17. |

The earlier inventory counted through those edges. R2 of the [shared
rules](../RE-001-node115-ownership-rules/rules.md) assigns the seven outer
bodies to vendored library code. I agree with those seven readings. In
the eighth case, 0x4e13b30, the inventory already says library. Here the
visitor text is in 0x4d9c2d0 through 0x649ad18+24. That disagreement is gone.
The [comparison](../RE-001-node115-vaults-binary-inventory/differences.tsv)
now records 10 − 1 + 7 = 16 differences, retaining all nine other cases.
The original membership and equality checks run unchanged.

## Applying the seven decisions

The inventory now assigns all seven to `foundation/vendored-crates`.
None has peer scope. After reading the target again, the seven extents and
all placed bytes are unchanged. The [owner history](../RE-001-node115-function-owners/moved-windows.tsv)
records each transition. The [five superseded moves](superseded.tsv) came
from foundation. Three returned to the same dependency and two acquired
the vendored tag. Two additional writers came from vaults. The inventory's
`moved.tsv` records the net changes so earlier replays restore the original
component and dependency. The old single-step check failed at 0x28bb610
because its two recorded transitions went through vaults. The inventory
test now checks the exact ordered pairs for all five and the net result,
including the three that returned to their original owners.

The 83-window relocation test originally rolled the entire history back
for a window outside vaults. It then failed on the earlier foundation
owner. The test now replays the 13 departures from this packet and
checks the same 83 promoted records. The call table drops one trailing
space on the truncated label of 0x3f38b20. No operands are normalized.

The [live audit](../RE-001-node115-agy-vaults-identity-closure/) counts
262 functions and 386,587 bytes. Seven direct data addresses and 36 code
targets leave the vault witness lists. All 651 remaining data witnesses
were recovered unchanged from instruction displacements. Neither weak
R7 assignment is among the seven moves. The text
detector recognizes the patterns listed in the inventory scanner and
cannot establish the absence of every inlined operation.

## Reproduction

From repository root, Python 3.14 and Capstone 5.0.7.

```sh
J=research/work-items/RE-001-i3925-vaults-library-boundaries
V=research/work-items/RE-001-node115-vaults-binary-inventory
python3 -B "$J/replay.py" | cmp - "$J/offline.log"
python3 -B "$V/inventory.py" --check
python3 -B "$V/measure.py" --check
(cd "$J" && sha256sum -c MANIFEST.sha256)
(cd "$V" && sha256sum -c MANIFEST.sha256)
```
