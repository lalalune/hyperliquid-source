# RE-008 #3926 · Which QC reaches state on proposal receipt?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base 690da77c3aa046c06628dbb7d4bdd1320c3243dd. Regression base
1a70f4bd2b789b0efcfd14c865b3cbc3f6415391 has the same crate and packet.

## Evidence

Change types: non-ui
Proof of change: The base projects a pending header but lacks receipt-side
QC processing. Independent Rust in src/node115-consensus/src/voting.rs now
processes one admitted parent before the pending-block callback. A nonzero
storage result preserves that processing and skips the proposer round write.
Test results: The new tests alone failed to compile on base (E0599).
All three passed after implementation, and all three failed when the extra
QC was ignored. Twelve tests passed across four regression targets including
the new tests. Vendored dependencies emitted cfg warnings.
The test file passes rustfmt. Existing voting.rs formatting differences
were identical before and after excluding diff location headers.
Runtime logs: before.log and after.log retain offline commands, hashes,
focused compiler errors and test stdout. mutant.log retains negative stdout.
trace.log contains ELF VA disassembly, unwind extents, hashes, relocations
and 21/21 detected single-bit changes to instruction copies.

## Static observations

* Event table 0x61612c index 2 reaches 0x2e0b351. With B initially at
  rsp+0x730, B+0x11c supplies the 20-byte proposer. R12 receives the
  saturating successor of B+0x50 (direct) or B+0xa0 (TC). The earlier
  pending checks are a precondition. The 0x2786870 wrapper at 0x2e0eee4
  returns a failure sentinel of 2^63, branching past QC processing.
  See RE-008-signed-message-admission-115 for the wrapper contract.
* Success copies 0x178 bytes to B = rsp+0x4b0. RBP is 2^63+1.
  The comparisons at 0x2e0ef46 and 0x2e0efab select the following
  offsets from B. The second comparison overrides the first for direct
  blocks. The two collection-copy arms join at 0x2e0f2e4.

| Input | QC | QC round | Hash |
| --- | --- | --- | --- |
| B+0x18 equals RBP | 0x20 | 0x50 | 0x68 |
| TC, B+0xa8 equals RBP | 0x18 | 0x48 | 0x60 |
| TC with extra | 0xa8 | 0xd8 | 0xf0 |

* The strict unsigned bounds are upstream at 0x59d6fe6..0x59d6ffe.
  Admission requires TC high QC round < extra round < TC round. Receipt
  selects by presence. At 0x2e0f387 the assembled QC goes to 0x2e08750.
  It records the selected round and hash before comparing against +0x750.
  Both paths pass the absent TC sentinel to 0x2e19920. A QC below +0xae0
  skips the +0x838 write. Otherwise the QC advances the round and clears
  the local TC. See ../highest-qc-retention for the full replacement copy.
* 0x2e0f3bd hands the block to 0x2e1da10 regardless of the QC return.
  Only result byte zero reaches 0x2e1026f. The +0x988 entry helpers shared
  with ../vote-receipt use the saved proposer. CMOVB then CMOVBE store
  max(previous, min(post-QC round, block round)). Both exits join at
  0x2e0b60e before the next handler.

## Reproduce

From repository root with Python 3.12.3, Capstone 4.0.2, binutils 2.42,
stable Cargo/rustc 1.97.1 and the tracked lockfile. For before.log apply
only tests/vote_certificate.rs to the initial base and run the first Cargo
command. For the negative control use a fresh ignored copy as below.

```sh
d=research/work-items/RE-008-node115-hotstuff-vote-and-qc/proposal-receipt
c=src/node115-consensus
python3 "$d/trace.py" | diff - "$d/trace.log"
cargo +stable test --locked --offline --manifest-path "$c/Cargo.toml" --test vote_certificate proposal_receipt
cargo +stable test --locked --offline --manifest-path "$c/Cargo.toml" --test vote_certificate --test highest_qc --test advance_round_vectors --test vote_receipt
m=work/receipt-mutant
mkdir -p "$m/tests"
cp -R "$c/src" "$c/vendor" "$c/Cargo.lock" "$m/"
sed "s|path = \"../node115-|path = \"$PWD/src/node115-|g" "$c/Cargo.toml" > "$m/Cargo.toml"
cp "$c/tests/vote_certificate.rs" "$m/tests/"
sed -i 's/extra_qc.as_ref().unwrap_or(\&tc.high_qc)/\&tc.high_qc/' "$m/src/voting.rs"
cargo +stable test --locked --offline --manifest-path "$m/Cargo.toml" --test vote_certificate proposal_receipt
```

## Interpretation and limits

The synthetic admitted TC has round 3000 and high QC 2001. An extra QC
2009 leaves local TC 2010 intact at current round 2011. Extra QC 2011
clears it and advances to 2012. With a newer local QC, the selected older
parent is still recorded. Test inputs use empty collections and assume
admission. The callback models zero as success and nonzero as failure.
No captured execution, signing, physical layout equivalence, compiled byte
comparison, masks, complete call graph or gate claim. Earlier pending checks,
storage internals and the following commit path remain outside this slice.
Next trace when 0x2e1da10 displaces a competing pending block.
