# RE-008 #3928 · Expiry of manual unjail history

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Staking, independently authored Rust in `src/node115-staking`. Does cleanup
discard the start of a manual cooldown at the exact admission boundary?

## Evidence

`static.log` records selected ELF VAs, instruction bytes, data and RELATIVE
slots. GNU objdump 2.42 decodes from the indexed FDE starts. The ranges
are unwind extents. Only disassembler symbol annotations and trailing
spaces are stripped from instruction lines.

* Three calls through 0x64e7940 reach 0x3c35fe0. At 0x2be5b3d the caller
  copies 8+4 bytes and passes their address in RSI alongside state in RDI.
  The callee saves these in R12 and R13. The manual action reads +0x1a8
  at 0x3c3cd2b and uses +0x1c8 at 0x3c3cdd8. An occupied history entry
  feeds 0x3d66200 with the binary64 300.0 from 0x458f40. A later deadline
  gives 0x9f. See the parent packet for the other admission branches.
* The cleanup pass at 0x3c361f5 sends +0x1a8 to 0x454eeb0 or iterates
  through 0x38781c0. Both compare the supplied time directly to the row.
  The +0x1c8 pass at 0x3c36429/0x3c366d8 uses different helpers. These
  load the row time and 300.0 and inline the same deadline calculation
  as 0x3d66200, including slots 0x64e0f70, 0x64e0f78, 0x64e0aa0 and
  the fallback triple at 0x4679d0.
* Tree path 0x3878630 compares signed date then unsigned seconds and
  fraction. At 0x387881a only a lower fraction advances past the row.
  Equality reaches the length decrement at 0x387891a and removal through
  0x35b5d10. The caller repeats at 0x3c36923. Ring path 0x454f870
  increments the retained count for a lower time (0x454faa5). During
  compaction 0x454fcd4 skips a row on greater or equal, otherwise the
  row moves and 0x454fdb8 increments the count stored at 0x454fdd9.

Inference for valid timestamps in the existing CE-day model: keep +0x1a8
while `now < until`, and +0x1c8 while `now < last + 300s`. Both predicates
are signer-independent. Expiring a row leaves jail membership unchanged.
`JailingState::expire_and_prune` and `ValidatorLifecycleState::prune_jail_times`
share these passes. The live test follows registration, unjail and self-jail,
checks refusal one nanosecond before expiry, then verifies a fresh unjail.
The boundary cases use existing `cooldown_deadline_115` vectors for year
zero, a leap second and clamping at the maximum date.

## Reproduce from the repository root

```bash
q=research/work-items/RE-008-node115-staking-jailing/jail-clock-expiry
make fde-index
bash "$q/replay.sh" > work/jail-static.log
cmp "$q/static.log" work/jail-static.log
s=src/node115-staking
export CARGO_TARGET_DIR=work/target/jail-clock
cargo +stable test --locked --offline --quiet --manifest-path "$s/Cargo.toml" --test manual_unjail expiry_drops
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --test manual_unjail
cargo +stable test --locked --offline --quiet --manifest-path "$s/Cargo.toml"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

`before.log` ran the first test command with just the first added test on
6aab5d76a17fdc39c60c52d4732350a8430a121b. The expired history remained
(exit 101). `after.log` records source hashes and results on the patch over
83a32ff517a5858fc2eef3dd6b62c1e1c7363f85 (unchanged crate and locked
dependencies across refresh). Cargo and rustc 1.97.1, default test profile,
4/4 manual tests and 121/121 crate tests passed. Suite output retains each
test result line. Stable rustfmt reports the same pre-existing formatting
differences in validator_lifecycle.rs before and after.

`equality-control.log` shows the same test rejecting a one-operator change
(exit 101) in an isolated copy using the same dependencies.

```bash
tmp=$(mktemp -d work/jail-control.XXXXXX)
mkdir "$tmp/node115-staking"
cp -r "$s"/{Cargo.toml,Cargo.lock,src,tests} "$tmp/node115-staking/"
for dep in $(awk -F'"' '/^name = / {print $2}' "$s/Cargo.lock"); do
    if [ "$dep" != node115-staking ]; then ln -s "$PWD/src/$dep" "$tmp/$dep"; fi
done
sed -i '/history.retain/s/ > now/ >= now/' "$tmp/node115-staking/src/jailing.rs"
CARGO_TARGET_DIR="$tmp/target" cargo +stable test --locked --offline --quiet --manifest-path "$tmp/node115-staking/Cargo.toml" --test manual_unjail expiry_drops
```

Static only. No scheduling, admission bypass, native execution, storage layout
equivalence, compiled comparison or gate claim. Existing vote pruning remains
unverified. Next trace the predicate at 0x4230410 called by 0x3d6e9d0 before
the time-map passes to resolve which pending vote rows are removed.
