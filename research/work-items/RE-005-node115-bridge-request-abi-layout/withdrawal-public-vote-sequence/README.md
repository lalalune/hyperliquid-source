# RE-005 #3917 bridge withdrawal hash order and successive public votes

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Source base ecd82e08251aa732c51c72c6913a2babfc8b572b.

## Reproduce

Run these commands at repository root with the base commit available.

```sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout
bash "$d/withdrawal-public-vote-sequence/run.sh"
bash "$d/withdrawal-compact-recovery/run.sh"
bash "$d/withdrawal-roster-caller/run.sh"
objdump -Mintel -d --start-address=0x169e950 --stop-address=0x169f713 artifacts/node/115/hl-node | grep -E '64e0148|64e0150'
```

[offline.log](offline.log) includes versions, input hashes, compiler warning
summaries, the comparison, sibling results and filtered call bytes.
The replay uses the existing offline Cargo lock and vendored verification
backend of node115-consensus in a transient target directory. Only the
probe uses that dependency. No signing, private inputs or captured execution.

## Evidence

Change types: non-ui
Test results: 60 sequential calls matched 64,188 comparison bytes at each of opt 0 and 3. Both sibling probes also passed at both levels, with 19 Cargo tests per profile.
Proof of change: The base tracker.rs first differs at offset 292, sending the 82-byte type to Keccak before the name. The corrected withdrawal_digest_from_request hashes Exchange, version 1 and type in observed order. The final domain word layout and digest stay unchanged.
Runtime logs: [offline.log](offline.log)

The action-wire static interpreter starts at ELF VA 0x44d7210 with a
synthetic R8 record. It follows 0x4526e40, tag dispatch at 0x4526230,
contract name formatting and packing, connection encoding, 0x46e1cb0
and 0x169e950. The 0x154ad50 hook checks both key limbs and network,
then returns the corresponding address from the embedded records at
0x466f0d and 0x466ed5. The capture at 0x44d73c1 checks all 72 signature
bytes and takes the actual digest argument. Hash input lengths begin
224, 64, 8, 1, 82, 160. Every input byte is compared in order with Rust.
The model supplies memory services and Keccak. The registry loader,
allocator, feature detection and CPU execution remain outside the claim.

The RE-010 public recovery interpreter separately traces 0x1536a90 with
that digest and the existing synthetic R and S. Its modeled public points
are independent of the Rust probe's verification-only secp256k1 backend.
[vectors.tsv](vectors.tsv) freezes both recovered addresses per request.
The 54 successful recovery traces include 12 initial address derivations.
Negative controls cover v=2, order-sized and zero r, wrong signer and
a changed user byte. The remaining state expectations are logical models
from withdrawal-paired-selection and withdrawal-active-quorum. The
0x368b435 and 0x368b490 checks bracket mutation when unselected.
One vote with weight two of three stays at equality, a repeat replaces
the same row, the other validator crosses quorum and later replacements
preserve selection. Each step compares the full reply and sorted rows.
The error handle is synthetic. No native ownership, post-recovery machine
trace of the tracker, compiled identity, masks, registration or gate claimed.
Next trace the registry read with an initialized synthetic tree in place
of the 0x154ad50 hook.
