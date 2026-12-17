# RE-005 #3912 proposal votes order and framing

Action-wire, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 931775f20368d4ffdb0622844c86d25c42932ab9. Static observations and
independent Rust. Ring interpretation inferred from pointer arithmetic.

## Reproduce

From root run
`bash research/work-items/RE-005-node115-action-named-wire/proposal-votes/test.sh`.
tests.log records tool versions and offline output with root path removed.
Recreate ring.asm from the two full ELF VA FDE ranges in order using

```bash
for range in 2d57390:2d5746e 2235830:2235b6f; do
  objdump -d -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} artifacts/node/115/hl-node | sed 's/ <.*//;s/[[:space:]]*$//'
done
```

## Evidence

target.log lists exclusive FDE ends and hashes. The probe imports the
sibling proposal-vote-pair static replay, including reserve and copy models.
It extends the RE-015 evaluator at two checked register IMUL instructions
with low 64-bit products. The next shift or add replaces the flags.
No captured code runs. Prior wave20 RMP census IDs ending 2235830 and
228dc90 identify the two existing windows. This connects their call sites.

0x241d5c2 passes proposal +48 to 0x2d57390. With ordinary capacity,
+8 is storage, +16 head and +24 count relative to that field. The wrapper
splits at capacity, scales indices by 40 and passes iterator variant 2 at
0x2d57460. At 0x223584a the two byte spans become counts via right shift
three then multiplication by the inverse of five modulo 2^64. The sum
selects the array header at 0x22358d9 for counts fitting u32.
0x22359dd switches spans on exhaustion. 0x2235a09 advances 40 bytes
and 0x2235a15 selects the record at +24. The pair call at 0x22359ab
branches to 0x2235aa5 on error. Normal exhaustion calls 0x227e1b0.
With capacity 2^63 and null root, the wrapper selects variant zero
and 0x23856c0 yields no entries even with a synthetic stale count.

## Implementation and comparison

Previously Proposal required callers to supply all votes bytes. In
src/node115-governance-codec/src/proposal.rs append_votes iterates a
VecDeque and append_with_votes binds the outer mode to each record.
Existing Cargo.lock unchanged. Debug and release each match 40 collection,
14 header and four parent cases including both spare capacities. Synthetic
slots use descending address bytes and distinct weights to detect sorting
or reversal. Large counts stop immediately after header return. Parent
tests substitute only end (nil marker), leaving all votes calls intact.

## Results and limitations

64/64 collection and 12/12 parent static helper faults preserve the
expected prefix, call order and error words. Three mutations to record
offset, header base and pair marker are detected. Rust Vec assumes
successful writes. No allocator or unwind identity, nonempty tree replay,
length above u32, buffered mode or native layout claim. No compiled byte
comparison, normalization masks, new registration or gate request.
Next trace nonempty variant one at 0x23856c0 and compare its order with
the ring for equivalent logical entries.
