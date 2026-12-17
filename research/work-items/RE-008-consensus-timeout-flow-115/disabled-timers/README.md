# RE-008 #3926 · Disabled consensus timers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Comparison base `3cebe9877613afa23591527335e1597254e4691f`. Only the first-party
`src/node115-consensus/src/timeout_flow.rs` selector projection changes.

## Evidence

ELF VA `0x2af7c40` calls `0x2cdca20`. The selector FDE ends at
`0x2cddea5` exclusive. Its 5,253 bytes at file offset `0x2cdba20`
hash to the second digest in [offline.log](offline.log), matching
[the parent record](../evidence.json). See [raw instructions](../instructions.tsv).

* `0x2cdcafc` clears r15d. Each iteration saves it in r12d at
  `0x2cdcb7f`. Both timer arms restore that value before testing the
  done bits (`a8 20` and `a8 40`). A set bit skips the arm.
* At `0x2cdcd54` and `0x2cdcd91`, `41 b7 01` sets r15b **before**
  `80 7b 18 01` checks the timer byte. A disabled arm jumps directly
  to `0x2cdcb63`, preserving 1 and bypassing the poll through slot
  `0x64e0858`. A later ready arm can still fire.
* After nine arms, `0x2cdda48` tests r15b bit zero. Set adds seven to
  `0x8000000000000004` (pending), clear adds six (all complete).

The Rust helper previously skipped disabled timers as if their done bits
were set. [Selector cases](../cases.tsv) with start 5 and all other arms
masked give pending for off/masked, masked/off and off/off. Masked/masked
gives complete. Off/ready fires the second timer. The tests pass zero
even for unused poll bytes to detect an accidental poll of a disabled arm.

## Reproduce from the repository root

```sh
p=research/work-items/RE-008-consensus-timeout-flow-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
b=artifacts/node/115/hl-node
sha256sum "$b"
dd if="$b" bs=1 skip=$((0x2cdba20)) count=5253 status=none | sha256sum
objdump -d -Mintel --start-address=0x2cdcd41 --stop-address=0x2cdcdba "$b"
objdump -d -Mintel --start-address=0x2cdda3e --stop-address=0x2cdda60 "$b"
cargo +stable test --offline --locked --manifest-path src/node115-consensus/Cargo.toml --target-dir work/re008-3926/target --lib timeout_flow::tests
cargo +stable test --offline --locked --manifest-path src/node115-consensus/Cargo.toml --target-dir work/re008-3926/target
```

For the negative control, combine the base file up to (excluding)
`#[cfg(test)]` with the fixed file from that marker onward in a scratch
checkout and repeat the focused command. It fails with AllComplete for
off/masked. The fix passes 4/4 focused and 129/129 crate tests including
round advancement and vote timing. Cargo and rustc 1.97.1, default test
profile, unchanged Cargo.lock. The log retains focused output and selected
full-suite lines with summed counts.

As a separate scratch check, compare each `select` row excluding start 6
(second timer first), `extra_clear` and mode `other` (non-boolean enabled).
Set done for masked, enabled unless off, poll byte zero for ready and
the supplied byte otherwise. Pass false for other pending. Compare tag,
`0x19f | first_done << 5 | second_done << 6` and both enabled outputs.
Across 133 retained rows the 24 mismatches fell to zero. The log shows
the first three base differences (start, modes, actual tag, expected tag).

Static observations and offline Rust tests only. No runtime wiring,
binary equivalence, quorum changes or gate credit. The helper still
visits the first timer first. Resolving both-ready priority across all
nine rotation starts requires the caller's starting arm.
