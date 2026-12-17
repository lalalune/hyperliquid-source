# RE-005 | Certificate scalars and nested vote budget peaks

Serialization fork, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0ddb0a389aa0624e4579c8dd89838cc7964451c7.

## Evidence

Change types: non-ui
Proof of change: Base had no certificate Decode in the fork. The array
control in before.log charges 40 on a bad first field where five
sequential reads must stop at 8. QuorumWire and TimeoutWire in
src/bincode-fork/src/de.rs now preserve that order and compose the
signature groups with distinct vote reservation widths.
Runtime logs: static.log, before.log, after.log, compare.log.
Test results: 33/33 debug and release. certificate_votes.rs checks
each scalar, both row peaks and multiplication overflow, all 20 signer
cuts per type, the extra timeout word, second-row refund, out-of-order
signers and nonminimal encoding. compare.rs compares independent Rust
paths on 131 inputs (130 proper certificate prefixes and a full client
with suffix) times 384 limits. All 50290 failures agreed on cursor and
charge and all 14 successes matched after accounting for the final two
option bytes and empty attachment count. The outer prefix charge is
8 + 65 + 20 + 8 + 8 + 4 + 4 = 117. The two decoders are projections
of the same static evidence. This comparison checks status and state,
not identity of all error fields or native execution.

## Target bindings

static.log retains ten complete ELF VA FDEs. Five 0x5821250 calls
at 0x5968d3c through 0x5968db8 precede 0x5821430 (32 bytes) and
0x4de6470. That wrapper selects 0x5820e50 for 0x5825e60. The timeout
reader 0x5968f10 reads a word and the quorum certificate before
selecting 0x5820c70 for 0x58258f0. Both vector readers call 0x5821250.
Multipliers at 0x5825ea1 and 0x5825931 are 96 and 104. Overflow
branches bypass the charge store, limit checks follow it. Refunds at
0x5825fc4 and 0x5825a56 precede register calls. Both callbacks read
20 bytes before calling 0x542efe0 or 0x542c290. Only the latter adds
a 0x5821250 scalar. Each then reads two groups via 0x5821540 and
one raw octet. See sibling signature-limb-groups for group internals.

## Reproduce

From repository root with static.log toolchain and locked local crates

    p=research/work-items/RE-005-node115-bincode-fork-codec/certificate-vote-limits
    bash "$p/static.sh"
    bash "$p/compare.sh"
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --release

For before.log replace the QuorumWire scalar loop including its
initialization with `let fields = <[u64; 5]>::decode(decoder)?;`
and add --test certificate_votes to the debug command. Cargo paths
redacted. Only reconstructed Rust ran. At base make verify stopped
on the unrelated src/node115-risk-candidate-scan/lib.rs digest
(725bc7b4 versus 6792013e in RE-012-position-integer-115/candidate).
catalogue-check reported stale shared README.md.

Scope covers standard varint slice input, logical ordered rows and
budget effects. Allocation, map normalization, native layout, cleanup,
compiled identity and full header handling remain open. No masks,
registration or gate proposed. Next bind parent variant diagnostics
and the optional quorum following timeout rows.
