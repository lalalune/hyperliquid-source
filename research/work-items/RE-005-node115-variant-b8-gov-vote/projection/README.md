# RE-005 #3912 · GovVote multisig projection

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Published baseline `6db0590d1e0349cead3be882449011d09258651d`.
Which replies does the helper at 0x46e5ab0 write, and what survives
the method and dispatcher? The existing typed context checks and
[prior method trace](../README.md) cover the four guards. The baseline
signer API loses the native error word and has no record projection.

## Offline replay

From the repository root after `make index fde-index`, run

```sh
p=research/work-items/RE-005-node115-variant-b8-gov-vote/projection
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records tool versions, source and lock hashes,
raw Intel disassembly, relocations, fixture rows, and test results.
[replay.sh](replay.sh) needs the baseline Git object, standard GNU tools
and Rust. It uses locked offline Cargo builds and an optimized Rust
test linked to the debug library. Scratch copies stay under
`work/3912/b8-projection`. No captured instructions run. All helper replies
are synthetic. No signing, digest calculation for actions or network access.

## Observations

Addresses are linked ELF VAs. The .text file offset is VA minus 0x1000.
The FDE rows locate ranges. The calls, branches and stores establish the
following paths independently of symbol labels printed by objdump.

* Dispatcher 0x36c3180 selects index 50 for 0xb8. The rel32 at 0x79b1e8
  added to 0x79b120 gives 0x36c33b2. The slot 0x64e8e38 resolves to
  0x44f5790. The local record contains 32 bytes each of chain ID and
  proposal ID, LE nonce at +64, the two addresses at +72 and +92, then
  chain and choice at +112 and +113. Field names follow the six existing
  0x442fe20 layout rows. The method checks chain, vault bit, full nonce,
  then expiry presence. First failure writes only 0x93, 0x15, 0x60 or
  0x90 respectively as a little-endian u16.
* On pass, 0x44f5841 loads argument seven for 0x46e5ab0. That helper
  preserves it in R14 while 0x442fe20 receives the record. The wrapper
  checks the result from slot 0x64ea9f0 and writes tag 1 at 0x442ff88
  or 0 at 0x44300fd. On its error branch the helper eventually writes
  the return word of 0x4303490 at reply +8 and tag 1 at 0x46e5c51.
* Otherwise 0x46e5b00 passes the original reply pointer, argument seven
  and 32 wrapper bytes through 0x64e0ad8 to 0x1536a90. Its loads span
  65 bytes of argument seven, consistent with the signature input.
  Success writes 16 + 4 bytes at reply +1 and +17 and tag 0 at
  0x1536efc. Error exits converge at 0x1536f14, writing an opaque
  return word at +8 and tag 1 at 0x1536f1d. The helper returns directly.

| Reply | Method at 0x44f5858 onward | Dispatcher |
| --- | --- | --- |
| 1 | 0x7e and reply[8..16] at +8 | Same initialized fields via 0x36c4d2e and 0x36c533c |
| 0 | 0x1a2, marker 1 at +2, reply[1..21] at +3 | 0x3703e90 consumes the marker and places the signer at +2 after 0x1a2 |

The method compares against exactly 1. Other synthetic bytes take the
same arm as 0. Neither producer shows a third normal tag. The dispatcher
copies scratch bytes across a larger error slot. Only the fields written
by the method have defined meaning here.

## Implementation and comparisons

`src/action-wire/src/user/gov_vote.rs` adds
`UserSignedAction::project_gov_vote_multisig` and typed result writers,
exported from `user.rs`. It reuses `check_context` and constructs the
record only when observable by the callback. Typed options model presence,
including zero-valued vault and expiry. No other action route changes.

* `src/action-wire/tests/gov_vote.rs` fails with E0599 against the baseline
  and passes both tests after implementation. It checks the 17 multisig
  cases for index 50 in `RE-005-node115-action-signing/admission.tsv`,
  including high-bit nonce mismatch, and all 256 reply bytes. The tests
  reject all three mutants (nonzero predicate, shifted word, shifted user).
* [probe.rs](probe.rs) reads opcode-checked operands from the ELF and
  compares dispatcher output for all five GovVote MessagePack bodies in
  `RE-005-node115-action-signing/actions.tsv` across the three return
  sites. All 15 comparisons passed. No fixture digest columns are used.

Static branch tracing is manual. The callback abstracts the helper and
its seventh argument. This does not prove error reachability for valid
votes, ownership of error words, signer authenticity, execution behavior
or compiled equivalence. No normalization, byte coverage or gate change.
Next determine which errors 0x44ffa30 can actually return for typed votes.
