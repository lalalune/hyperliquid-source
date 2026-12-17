# RE-011 #3917 • Deposit report lookup and search closure

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and local MIT source revision `b7afab26968638c5f50e58fd5f8796fe725a398a`.
Only this packet changes. The new candidate is **0x3f0e280..0x3f0e377**.

## Observations

The predicate was source-cited in the mapped inventory without a comparison.
The caller FDE 0x44d6400 passes pointers to stack +0x70 and +0xb0 at
0x44d65ad. The 64-byte first copy starts at 0x44d654e. A zero AL branches
at 0x44d65b4 to 0x44d666d and stores 0x2e. Fallthrough calls 0x3f0e670
at 0x44d65d7. This identifies a specific consumer inside the deposit path.
The caller also has a separate call at 0x44d660b, so this predicate does
not guard every path to that callee.

The predicate tests the word at +0x18 with NEG/JNO. Tree hits address
node +0x2f0 +72*i. Wrapped flat hits address base +0x68 +136*i.
Both paths then test the inner map and return membership. The compiler
reproduces the two outer searches (0x35beca0 and 0x45544d0), the inner
pair (0x35be980 and 0x45541a0, also catalogued for withdrawal terms),
and the slice search 0x4544f20 reached twice from 0x45544d0.

One build gives **233/247 raw, 231/231 fixed** for the new window.
The four call rel32 fields begin at +0x33, +0x6d, +0x81 and +0xdf.
Across six FDEs including five prior windows, 2,400/2,458 raw bytes
and 2,394/2,394 fixed bytes agree. Zero raw-equal bodies, six
relocation-qualified, zero unmatched in this comparison. Only six
direct call rel32 and ten RIP disp32 operands differ by placement.
Each is checked against its paired compiler symbol or the unique zero-addend
memcmp GLOB_DAT slot in each ELF. The report tree loads that slot into
r15 at +0x22 for the call at +0x78. There are no other data or vtable
references in these bodies. See offline.log for offsets in hex and counts
in decimal. Internal branches, padding and all other bytes compare literally.

## Interpretation and limits

The Rust model combines the membership semantics of
src/bridge/src/deposit_votes.rs with the live SmallMap and the layout
hypotheses of RE-011-node115-bridge-identity-batch-25/probe.rs.
The additional groups export models reuse of the report lookup. Its own
body has no identity claim. Matching code supports the event/report
interpretation and shared search implementations. It cannot establish
names, unused fields, original compiler flags or the runtime libc provider.
A single-object -O trial inlined searches (1,630 bytes), and an earlier
ThinLTO version projecting votes after the outer lookup emitted 253 bytes.
Projecting inside each arm and using inline threshold 100 produces 247.
No node execution, external calls at runtime or signing occurred.

At the base, joining inventory.tsv on both start and end to
research/catalogue/byte-coverage.json windows yields 268 bridge
implementations, 30 bridge dependencies, six implementations elsewhere
(three vaults, two l1-shared, one action-wire) and 61 absent. Another
16 bridge implementations lie outside that inventory. The independent
31-body Location and business closure has 29 comparisons and still lacks
0x5afedf0 and 0x5aff7c0. This result resolves one of the 61 for review.
Neither set bounds the module. Bracketed neighbors require consumer proof,
and the deposit caller, 0x3f0e670, vote inserts, withdrawal and validator
signing paths and their remaining data and call dependencies still need
full reconciliation. Next trace the second consumer at 0x44d660b against
the first before assigning the shared callee. No gate or registry changes.

## Evidence

Change types: non-ui

Test results: run from repository root on Linux AMD64 with the versions
printed in offline.log. The verifier builds only local Rust in ignored work/
and reads both ELFs statically. It binary-searches .eh_frame_hdr, checks
CIE encoding and FDE extents, decodes all instructions and walks direct CFG
edges with calls falling through, allowing skipped NOPs. It rejects four
one-bit changes to actual target slices (caller condition, call destination,
tree offset and GOT displacement) after the artifact hash check.

```sh
p=research/work-items/RE-011-node115-whole-bridge-proof
python3 "$p/verify.py" > work/whole-bridge-replay.log
diff -u "$p/offline.log" work/whole-bridge-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: verify.py contains the exact rustc command and requires
a unique compiler address per symbol family and FDE size. No target code
is supplied to rustc. The new predicate and existing helpers must match
together, including the four consumer-to-search bindings.
