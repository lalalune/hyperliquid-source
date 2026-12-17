# RE-010 · Digest tracker effects for VoteL1Hash and VoteAbciDigest

**Correction for #115.** The signed tuple uses BLAKE3. The original
SHA-256 fixtures in this packet are retained as negative controls.
The two algorithms share the eight initialization words at 0x457ae0.
The update and finalize slots at 0x64df510 and 0x64df518 resolve to
0x160b3a0 and 0x160bcd0. The first handles 1,024-byte chunks and the
second sets the root flag at 0x160bd08. The [linked vote hash
study](../RE-012-node115-gossip-vote-hash/vote.py) checks the common
context layout against the ABCI hash path. The current dispatch tests
use its BLAKE3 fixtures. The logs below describe the earlier build.

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Static ELF only.

This extends the [authenticated vote handlers](../RE-010-node115-digest-votes/README.md)
from their former continuation through the record, selection and watermark
writes. The implementation covers `src/action-dispatch/src/{selection,accounts,digest_vote}.rs`
and `tests/handler_admission.rs` in that crate. Cargo resolves the existing
vote-admission and support-gate crates and updates the two dependent locks.

## Observations

* Switch cells 86 and 87 go through 0x2bdaf18 and 0x2bdb0c8. Their wrappers
  call 0x283ad10 and 0x294fdd0. The inner calls use distinct tracker bases
  at exchange +0x3d98 and +0x3e50. Both take history +0x3f08, staking
  +0xd88, a mode byte from +0xb9a and the exchange pointer on the stack.
  Success word 0x1a2 and the byte at +2 become tag 0x0a and the byte at +1.
* 0x27606d0 and 0x2760bc0 receive (signature pointer, height, digest,
  original caller). The first two lookups over staking +0xd0 call
  0x3c3a3f0 and 0x3c3d240 through slots 0x64e6470 and 0x64e4f18.
  The wrapped representation has stride 0x70 and the compared address
  at row +0x54. The tree compares value +0x3c. Both branches stop at
  the **first** matching signer and use the corresponding 20-byte key.
  See 0x3c3a533, 0x3c3a5bc, 0x3c3d373 and 0x3c3d3fc.
* Only the first lookup checks that key in the mode-specific set from
  0x46f3fc0. The slot at 0x64e5be8 leads to the table at 0x7d92d4.
  Modes 1, 2, 3 select globals 0x64fdb50, 0x64fdb70, 0x64fdb30.
  The corresponding initializers each insert four keys. Mode zero goes
  to 0x46f401e when this lookup runs. The Rust host returns InvalidChain
  for the native panic path. When +0x90 is clear, the privileged test
  succeeds and height equals exchange +0x10, the record function writes
  the presence byte and all 32 digest bytes at +0x91 and +0x92.
* The second lookup's key must occur in the tree at staking +0x30
  (exchange +0xdb8). Separately, 0x36ca5b0 uses the active history
  selector at +0x58 and returns the **last** matching 32-byte key.
  If both memberships fail, the privileged caller succeeds with byte
  zero. Other callers get 0x95. The active history can differ from
  the vote height. See [key history](../RE-017-node115-digest-key-history-source/README.md).
* The record functions pass both optional keys and a 72-byte signature
  to 0x28aeac0 and 0x28b2f10. They process the 32-byte key first, testing
  eligibility via slot 0x64e6ac0 to 0x37141b0. The 20-byte path checks
  the allowed tree. A conflicting selection skips the key. An existing
  candidate bypasses the capacity scan. The unsigned branches after
  0x28afaf0 and 0x28b3f40 skip a new candidate above 2,199 pending
  occurrences for that key, excluding each selected digest.
  The second family observes the first write. See the
  [admission evidence](../RE-017-node115-digest-vote-admission/README.md).
* The insertions use 0x2dc0df0 and 0x2dc0820. A matching candidate
  can replace a signature even after selection. The two calls to
  0x28a9db0 around the write test active stake via 0x36c7f70 and
  0x422e0f0, followed on success by 0x2738c80. Stake comparison is
  strict with checked sums and widened products. The address test
  bypasses zero fraction at tracker +0x38. Otherwise the binary64
  comparison is strictly greater than fraction times tree length.
  A false-to-true crossing writes zero to entry +0x20 and the digest
  to +0x21 and +0x31. See [selection](../RE-017-node115-digest-selection-transition/README.md).
  The returned populated value reports this transition. Replacing a
  signature by itself does not produce the success byte one.
* On a crossing the record calls 0x27605d0 or 0x27604d0.
  The unsigned maximum goes to +0x80. 0x2daf740 inserts or replaces
  the height's 12-byte time from exchange +0x60 in the +0x60 map.
  Equality with exchange +0x10 writes the word 1 at +0x90, setting
  the marker and clearing the optional digest tag. The incoming
  height minus 50,000, floored at zero, goes to 0x28ac490 or
  0x28aced0. These functions pass the candidate map at +0x18 to
  0x2dd1180 or 0x2dd1680 and replace it with the returned suffix.
  The tree search advances only on unsigned greater at 0x1cd18d5.
  The wrapped search at 0x24c4620 uses unsigned below at 0x24c46a6
  and 0x24c46f6. The cutoff height survives. The schedule at +0x60
  is outside this split. This extends the
  [watermark analysis](../abci-tracker-lookup-watermark-115/README.md).

## Interpretation and limits

The actions use one immutable set of supplied validator profiles,
active weights, current height and exchange clock per call. A missing
clock for a member vote is a detached-input error checked before mutation.
Address sets reuse `l1_shared::chain_ext`. Membership, candidate support
and signature storage are separate. The Rust signature keeps 65 meaningful
bytes. The tracker state exposes candidate selection, signatures, the
boundary marker, scheduled times and watermark. The ABCI replay fixture
takes preclassified voters and accepts only the ABCI tag. These handlers
instead take authenticated messages from both dispatch branches and
use the same two lower-level decision crates as that fixture.

The prior-candidate diagnostic, temporary clones, allocation and cleanup,
native map layouts, history production, subsequent timers, rechecks,
replay handoff and trusted-root validation are out of scope. No captured
node was run. No byte-window or milestone change is requested.

## Reproduction

Python 3.14.10, Capstone 5.0.7 and Nettle verify 39 FDE decodes, 1,016
individual instruction mutations, two switch cells, ten slot bindings
and five data controls. Public recovery fixtures exercise both parities
for eight messages without private keys. Tests include duplicate signer
addresses, all twelve privileged keys, a conflicting digest, late replacement,
strict fractional equality, exact two-thirds, overflow, a changed weight
view, 2,199 and 2,200 pending votes, out-of-order heights and pruning.

Rust 1.95.0 passed 92 dispatch tests per profile, strict Clippy, eight
vote dependency tests, eight l1-shared tests and 44 exchange tests.
The local rebuilt-node run passed three and failed seven at the
EvmStateStorage lookup. See `node.log` for this independent storage
failure, also observed in the [withdrawal run](../RE-010-node115-withdrawal-signatures/README.md).
Checkout prefixes in logs are redacted.

```sh
e=research/work-items/RE-010-node115-digest-tracker
python3 -B "$e/verify.py"
python3 -B "$e/vectors.py"
for crate in action-dispatch node115-digest-support-gate node115-digest-vote-admission l1-shared exchange; do
  cargo test --offline --locked --manifest-path "src/$crate/Cargo.toml"
done
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --release
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
