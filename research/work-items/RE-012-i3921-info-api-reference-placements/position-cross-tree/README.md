# RE-012 #3921 Info API account tree to position price

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 966a84555a98294334a4eabf4471e06d822f3909. Independent Rust in src/info-api/src/position/cross.rs, unchanged dependencies and locks.

## Evidence

Change types: non-ui
Runtime logs: [static disassembly and comparison](offline.log), [checks](tests.log), [initial failures](before.log).
Proof of change: project_account formerly stopped on every non-null tree, including the first count-zero case. It now consumes ordered key and position pairs in the existing margin fold.

The full FDE at 0x3beb980 constructs root, height and count from account +8/+16/+24 for the signed minimum sentinel. Its direct call at 0x3bebb05 reaches 0x37c5ba0..0x37c5dc4. Each step consumes one remaining element, descends left via +808, ascends through parent +704 and edge +800 at length +802, and advances through the right child of an internal key. The return pair at 0x37c5d71 identifies keys at +712 stride 8 and values at +0 stride 64. Rust visits in order with bounded recursion and checks backlinks. CrossTree denotes local rejection of inconsistent snapshots. Assume valid immutable trees and returning diagnostics. No panic or allocation equivalence.

Test results: replay.py constructs logical ordered products before projecting the serialized tree via check.rs. Heights 0 through 2, widths 1 through 11 at endpoints, mixed excluded rows, prefixes, signed saturation and both tiers. Controls corrupt counts, height, node length, child pointer, parent and edge. The initial integer division oracle differed by one bit at case 210. The corrected oracle explicitly converts to float before division per 0x2f06836/3b/43 in the position scan. Historical logs are unchanged.

## Reproduce

From root with work/ present, Python and Rust 1.95.0. Tool versions, SHA checks, bit flips, full FDE bytes and opt 0/3 results in offline.log. Text file offsets equal ELF VA minus 4096.

```sh
p=research/work-items/RE-012-i3921-info-api-reference-placements
python3 -B "$p/position-cross-tree/replay.py" | diff - "$p/position-cross-tree/offline.log"
bash "$p/position-accounts/tests.sh" position-cross-ring/replay position-accounts/replay position-isolated/replay
make verify catalogue-check
```

Only independent Rust executed. No placement or gate request. Next resolve the group word passed by callback at 0x2c80013/23.
