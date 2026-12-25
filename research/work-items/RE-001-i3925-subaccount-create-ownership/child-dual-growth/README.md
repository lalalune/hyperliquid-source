# RE-010 #3925 · Vaults and subaccounts, both child capacities exhausted

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 0c588650b3a5ef8928b1aa0a2f6b7c4c6e7ad2b3. MIT.

## Reproduce

From repository root with work/ present, Python 3.12.3, rustc 1.95.0,
GNU binutils 2.42. Static interpretation only. Only independent Rust
models run natively. No node execution.

```sh
set -eo pipefail
q=research/work-items/RE-001-i3925-subaccount-create-ownership/child-dual-growth
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | cmp - "$q/offline.log"
```

## Evidence and comparison

Prior child-index-rebuild kept row capacity spare. Prior child-row-reserve
kept index capacity spare. Here both start full. From handler ELF VA
0x285d01d through 0x285d0c2 or terminal error, the entry at 0x26f6bd0
calls 0x3ee0720 via 0x64e6280 at 0x26f6df4. At release through
0x3ddd030 the descriptor already references replacement buckets with
old count k. At 0x231dc90's realloc hook after 0x26f6e82 the index
contains k+1 entries and rows still have length and capacity k.
Retry via 0x26f6f59 requests 96*(k+1) after 192*k fails.

[Replay](paired.py) adapts the sibling rebuild fixtures. Compare every
replacement bucket byte against ../settings-index-growth/index.rs at
each row request and exit. Compare all live row bytes and returned offset
against ../child-index96/row.rs on success. Poison released allocations.
Hash, allocation, fill, release and terminal error are hooks. [Log](offline.log)
records two-build Rust identities, FDE ranges and hashes, slots, bucket
count, mixed flag, refusals, in-place flag, events, final descriptor,
index digest and focused disassembly.

## Results and limitations

50/50 across five bucket sizes and two hash patterns. 20 immediate and
20 retry successes split evenly between moved and stationary buffers.
10 double refusals reached 0x26f6fe0 with original live rows and pending
index intact. No inference of resumability after error. Changing retry
increment or rehash stride failed distinct comparisons. No compiled
window, masks, registration or gate claim. Next check lookup after
both buffers move. Deleted controls remain outside this fixture.
