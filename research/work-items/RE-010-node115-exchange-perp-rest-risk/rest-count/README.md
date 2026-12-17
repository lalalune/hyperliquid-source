# RE-010 #3919 exchange — feed perpetual rests back into account admission

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base ae7ebc875d255c0aa533dcda04b646f3e403b391.

## Reproduce

From root with cached crates and versions recorded in offline.log

    q=research/work-items/RE-010-node115-exchange-perp-rest-risk/rest-count
    bash "$q/check.sh" >work/rest-count.log
    cmp work/rest-count.log "$q/offline.log"
    bash "$q/../clamped-slab/check.sh" | grep mismatches
    for mode in '' --release; do
      cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test trading $mode
    done
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Use the packet with argument before on base for before.log. The probe
adapts the existing match-entry fixture to current registry types.

## Evidence

Change types: non-ui

Proof of change: The post-index call at ELF VA 0x23eebce sends the
20-byte user to 0x23fcb20. After 0x26f6bd0 resolves an entry from
state+0x968, the qword at row+0x20 increments, with CMOVE selecting
all ones on wrap. At cancellation 0x23d025e calls 0x23f6680 before
the 0x23d029c margin release. The same entry helper and offset feed
a zero-guarded decrement. These writes now affect the counts consumed
by OpenOrderState::allows_rest. Failed book operations bypass them.

Runtime logs: Raw instructions, call targets, FDE extents and hashes
are in offline.log. reference.py interprets both helper paths through
return with a non-10 discriminator, stub hash, successful lookup, fixed
row and empty auxiliary index with stubbed maintenance. It feeds the
resulting count into the existing [match-entry](../../RE-010-node115-exchange-perp-match-entry/)
static replay at 0x23ea310, including 0x23ede73 to 0x2a82220. This
composes states at the field boundary, assuming the same ordinary user.
No captured execution. Input is the parent Fixture. Each target row is
count and next admission reason after insert, then both after cancel.
Rust uses stage_perp_limit with fixed sufficient capacity, real book
insertion and cancellation, plus enter_perp_match at each checkpoint.

Test results: 24/24 cases differed before in each profile, including
eight incorrect subsequent admissions. Zero differences after. With
999 prior orders and zero volume, adding one now rejects the next
order with reason 24 until cancellation. At 500000000 scaled volume
the boundary moves by one. Both sides, two DEXs, an exempt all-ones
owner at u64::MAX, unrelated owner isolation, duplicate insert/cancel
and wrong-owner controls. Flipping CMOVE and the zero guard diverged.
See regression.log for clamped-slab and trading checks. No registry,
byte comparison, masks or full gate. Secondary indexes, discriminator
10 effects, real hash-table allocation and fill-driven removal remain
outside scope. Next trace full maker removal into the same count.
