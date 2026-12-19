# RE-010 #3924 · Deposit vote entry, arm 45

Component action-dispatch, source reference 9a8b13e0d1. Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can all three handlers reproduce the order of stores that prepare the
32-byte history key? Static comparison only. ELF VAs, exclusive ends.

## Evidence

| Path | Router call | Wrapper call | Handler FDE | Completion call target | Raw equal |
|---|---|---|---|---|---|
| Central | 0x2bdc5d3 | 0x2c150e7 | 0x283cc50..0x283cf7c | 0x2c00e90 | 801/812 |
| Timed | 0x55fa4cf | 0x5517697 | 0x5869820..0x5869b4c | 0x54ee070 | 802/812 |
| Recording | 0x55fb59f | 0x552f097 | 0x5869b50..0x5869e7c | 0x54ee690 | 802/812 |

Roles follow the [entry inventory](../RE-010-node115-action-entry-inventory/)
and [dispatch envelope](../RE-001-node115-l1-envelope/members.tsv).
Each handler decodes to 145 instructions. The verifier decodes the
six E8 sites from their own FDE starts. [census.json](census.json)
records the witnesses, helper extents, target bytes, CIE, CFA,
compiler symbols and all raw differences.

The first indirect call (+45) receives state +0x3f08, caller and the
qword at state +0x3f60. Recording shifts both by 0xb70. Only tag
0x1a2 continues. At +0x6d and +0x75 the low and high halves of the
key are stored in this order at stack +0x183 and +0x193. The bytes
at +0x182 and +0x1a3 become one and zero respectively. This agrees
with a present key and absent address in the signer argument.
The second call (+248) receives the votes at +0xba0 and a reference
to the validator set at +0xdb8 (also shifted for recording), as well
as history, signer, vote and a copy of the 12-byte time at +0x60.
There is no local validator set lookup. A successful vote with byte
6 at stack +0x80 skips completion. Other successful updates call the
path-specific function once, using the earlier time copy. Both success
paths return byte 0xe. Either error returns byte 0xf and stores the
error tag at output +16.

## Implementation and comparison

[vote.rs](vote.rs) adapts MIT vote.rs and imports types.rs from
[the validator-address sibling](../RE-010-node115-order-batch-and-validator-vote/README.md).
That packet left the three key handlers open. The negative control
captures a local key in the closure and builds the signer inside it.
That exchanges two stores, differing at offsets 111, 113, 119 and 121.
Constructing the signer with the lookup expression before creating the
closure reproduces the store order in all three handlers. The closure,
names and partial state, result and option types are inferences.

[bodies.bin](bodies.bin) contains the two distinct unplaced Rust
bodies once each. Central and timed share offset zero. Three disjoint
target FDEs, 2,405/2,436 raw equal bytes, no raw-equal functions,
three relocation-qualified. All 2,400 bytes outside the following
nine four-byte fields match. The verifier checks RELA type, addend
-4 and symbol, then the decoded operand and its destination.

* GOTPCREL +47 reaches slot 0x64e6478, relocated to the 907-byte
  [history lookup](../RE-017-node115-digest-key-history-source/README.md)
  at 0x36ca5b0.
* GOTPCREL +250 reaches slot 0x64e6a30, relocated to the 636-byte
  [bridge state operation](../RE-011-node115-bridge-deposit-votes/README.md)
  at 0x44d6400.
* PLT32 +515 references the finish section. Its target destinations
  are listed above, with FDE lengths 1,256, 1,557 and 1,564 respectively.

CIE and CFA match under the repository unwind comparator. No personality,
LSDA, vtable or other RIP-relative references occur in these windows.

## Reproduce

From the repository root on Linux x86-64 with the locked action-dispatch
logic harness dependencies available offline. [census.py](census.py)
uses its allocator rlib and rustc 1.95.0, 16 CGUs, thin LTO, checked
overflow and opt-level 3. Both object builds per layout must agree.
Use --write for initial capture only. The archive comparison permits
a different Rust symbol hash suffix. See [offline.log](offline.log)
for tool versions, input digest and raw comparison output.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-deposit-vote-entry
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
python3 -B "$p/census.py" --tests
python3 -B -m unittest tests.test_action_dispatch_order_batch_and_validator_vote_115 tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

## Results and limitations

All 2,472 single-bit mutations were rejected, covering each handler
byte, incoming call byte and CIE/CFA samples. [cases.rs](cases.rs)
uses synthetic state and test doubles to check both errors, unfinished
and completed votes, the signer payload, epoch selection and time.
No captured code was executed. The two imported calls and the compiler
finish stand-in provide boundaries only. No helper, caller, linked
image, runtime behavior or gate claim. Next compare the completion
functions and isolate the two upper paths' seven-byte length difference.
