# RE-010 #3924 · ClaimRewards in physical ring order

Linux x86-64 node #115, action-dispatch, worker part-action-dispatch-04.
Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The tested base is in tests.log. The submitted revision is the commit adding
this packet. Changes are confined to this packet and the claim-rewards
ring.rs adapter and tests/ring.rs.

## Evidence

Change types: non-ui

Test results: See tests.log and static.log. From the repository root with Python
3.12.3, pyelftools 0.32, Capstone 5.0.7 and rustc 1.95.0 on Linux AMD64, run

```sh
set -e
p=research/work-items/RE-010-node115-part-action-dispatch-04-proof
make doctor
make verify
python3 "$p/verify.py" > work/replay04
diff -u "$p/static.log" work/replay04
for mode in '' --release; do
  cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-claim-rewards/Cargo.toml --target-dir work/build04 $mode
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Previously lib.rs required ordered logical rows after lookup.
The new claim_ring accepts an already located physical buffer and updates its
active words in place. The adapter projects active slots into a temporary single-user map, calls the original claim function and copies paid rows back even after a local fault. It shares the original floor and payout
logic. The no_std crate uses core and alloc with no Cargo dependencies.
tests/contract.rs retains its four checks including the committed 10,000 cases
from tests/reference.py. tests/ring.rs checks every head and length for
capacities 1 through 12 using modular indexing, including inactive slots and
all seven words. A second test places dust and overflow before wrap, then a
zero with missing metadata, a fault and a payable row that must remain intact.
The third checks empty storage and local descriptor rejection.

Runtime logs: static.log records unmasked offline disassembly, FDE hashes,
the resolved call and a corrupt instruction rejected after digest validation.
tests.log records offline Rust results. No capture was run.

## Observed instructions and interpretation

The call at 0x2bfb874 resolves through 0x64e7a18 to 0x3c17fc0.
The caller compares the returned word to 0x1a2. After lookup the writer
negates the +0xa0 word and takes JNO to 0x3c18050 except for the signed
minimum sentinel. Reading +0xa0/+0xa8/+0xb0/+0xb8 as capacity, storage,
head and length explains the following operations for valid buffers.

* Zero length bypasses the head load. Otherwise the writer subtracts capacity
  once if head is at least capacity. For canonical heads this leaves head
  unchanged. At 0x3c18078 it subtracts remaining tail space from length.
  Unsigned JA keeps the excess only on strict overflow. Equality ends exactly
  at capacity. Three multiplies by 56 produce the two address ranges.
* Tag 2 reaches the first arm of 0x4506370 via 0x3c180f3. On exhaustion it
  promotes the second pair of pointers, replaces that pair with equal
  pointers, and returns a null key if still empty. Otherwise it advances
  56 bytes and returns the old pointer and old pointer plus eight.
* Thus key, pending and claimed are words 0, 2 and 3. The writer skips zero
  before conversion. At 0x3c18147 it clears pending. Both ordinary and
  carry paths store claimed before appending the original key and amount.
  This makes order observable even when a later conversion faults.

The verifier checks actual .eh_frame extents, full linear decode and direct
jump destinations within each extent, plus selected operands and the RELA
edge. The separate span calculation checks the modular test oracle. The
48-byte stride mutation is decoded afresh and fails the advance check.

## Limits

This extends the [logical writer](../RE-010-node115-claim-rewards-source/)
and independently checks the deque interpretation already represented in
node115-fees and registered in RE-001-i3913-fees-relocations-wave2.
No new registerable bytes, compiler identity, gate or full CFG claim.
The buffer contains initialized host words, with unique active keys and
canonical nonempty heads. Invalid ranges return None locally, without
claiming native handling of malformed structures. This excludes native
pointer ownership, tree traversal, diagnostics, allocation failure,
unwinding and settlement. Metadata faults retain the prior local projection.

The first integration attempt edited lib.rs and failed make verify because
RE-010-node115-claim-rewards-source pins its hash. That edit was withdrawn.
The adapter is a standalone Rust module imported by path by the integration
test. It is not exported by the pinned library or wired into dispatch.
Projection takes O(active length) temporary storage. The private map entry
does not reconstruct native lookup or imply a specific user identity.

The integrated check against 2fa41af074379a164f76d22bfc6079c9053df532 ran on macOS arm64 with Rust 1.95.0, Capstone 5.0.7 and pyelftools 0.33. The target remained the pinned Linux x86-64 ELF. The check runs only local Rust and static inspection. The retained Linux comparison logs use pyelftools 0.32.
