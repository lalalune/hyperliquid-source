# RE-005 #3917 bridge withdrawal tagged handoff

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent MIT Rust on base 60c5e8533afde459ccc932d856ac7c463161ecdb.

## Reproduce

From root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-tagged-handoff/run.sh`.
This includes the earlier guard, paired lookup and reply probes, locked
offline Cargo tests, and rustc opt-level 0 and 3 comparisons. The scripts
record tools, source hashes, complete static FDE hashes and selected raw
instruction bytes with original ELF VAs. No captured execution.

## Evidence

Change types: non-ui
Test results: Twelve crate tests passed. Each build matched 306,061 bytes over 1,901 new cases. Four displaced-copy controls failed as expected.
Proof of change: Previously keys and reply bytes were separate. src/node115-bridge-request-abi/src/handoff.rs joins the guard, reply and logical membership decision to the actual outgoing arguments. tests/handoff.rs checks ordering and the partial miss write.
Runtime logs: [offline.log](offline.log) includes static observations and the independent Rust comparisons.

## Observations and interpretation

In 0x44d7210..0x44d7860 the outer and nested misses converge on
0x44d77c0, which stores word 0x94. On paired success the caller replaces
the two temporary lookup copies with new arguments. At 0x44d76bd the
saved reply lanes go to RSP+0xf1 and +0x101. Byte one at +0xf0 prefixes
them. Four lanes and one qword from +0x160..+0x1a8 go to +0xa0..+0xe8.
The entry stores bind these 72 bytes to original R8[16..88), assuming
stable storage across the intervening helper. RDX and RCX point to the
original key slots. R8 and R9 now point to the tagged and auxiliary inputs.
The direct call at 0x44d7765 also takes RSI at owner+128 and two pushed
arguments, saved R12 and one. The model covers the four data arguments.

In 0x368acd0..0x368b9c4 the tag-one arm reads unaligned R8+1 and +17.
On the first pass through 0x368ade6 the saved tag selects 0x368adff.
The two lanes reach frame+0x1a0. Saved RCX supplies frame+0xa0 and
saved RDX supplies frame+0x280. A further block at 0x368b4fb stages
the frame+0x1a0 lanes at +0x200 for RDX, reloads the saved R9 pointer
into RCX and calls 0x3cddd50..0x3cde2f9 at 0x368b537. This last
block is a conditional use site. Its reachability and effects are open.

## Results and limitations

The static oracle follows decoded copy groups, assuming preserved slots
between groups. It tracks 128 input and 32 reply byte origins plus the
tag. The probe concatenates initialized key prefixes, tagged bytes and
auxiliary bytes for comparison only. One ascending case and all single-bit
positions outside the four excluded high amount bits and fixed 16-bit
reply tag exercise both used and ignored fields. The earlier probes cover
the guard and error tags. The comparison excludes key padding by design
and applies no masks. No claims over cryptography, helper production,
native map search implementation, cleanup, runtime or compiled identity.
No registration or gate requested. Next resolve which branches select
the two 0x3cddd50 call sites and which auxiliary bytes they consume.
