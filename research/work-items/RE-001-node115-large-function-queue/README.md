# RE-001 node #115: queue and claims for the large uncompared functions

Status: open work list with claims, not evidence of a match. No gate, window or byte credit changes.

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Taken at main `e2504dff2f3c960c54372f78c9d75e751d5f24e6` (2026-12-22).

At that commit 6,691 of the 135,313 .text FDEs (12,707,350 bytes) have no comparison window. This packet lists the ones
of 3,000 bytes or more, grouped by equal size and equal mnemonic sequence. `queue.tsv` gives, per group: lane, size,
number of copies, total bytes, a hash of the mnemonic sequence, all start addresses, and the owner lead with its rule
from RE-001-node115-function-owners. The owner is that packet's lead, not a new claim about ownership. Equal mnemonic
sequence is a hint that one source gives all copies; it is not proof.

**Claims.** The lanes in column 1 belong to one swarm that works largest-first from 2026-12-22. Fleets that work
smallest-first will rarely meet it. If you want one of these addresses, check main for a newer packet first. Claims lapse
on 2026-12-29 or when this packet says so.

## Reproduce

```
make fde-index
git lfs pull -I 'research/work-items/RE-001-node115-function-owners/*'
python3 -B research/work-items/RE-001-node115-large-function-queue/residual.py work/index/node-115-fde.tsv
```

The first line of output counts all and uncompared functions; `work/residual.tsv` holds every group. The counts fall as
windows land. `assign.py LANES.json OUT` produced the lane column.

## Limits

- An FDE extent is an unwind range. Split cold parts have their own FDE and appear separately.
- Functions with any overlapping window count as compared, including partial windows.
