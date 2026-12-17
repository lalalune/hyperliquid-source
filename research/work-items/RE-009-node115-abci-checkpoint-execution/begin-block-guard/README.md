# RE-009 #3923 · Compact begin-block bucket on empty and repeated rows

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The ABCI sources at the tested base `bfea22c21ce8bed0901fc32c44b49961e02ed5a5`
are unchanged at `25c4cda6f870a10abfeeb7529f7cd6c45726cfc9`.
See [static.log](static.log) for the tool versions, input and patched source hashes,
FDE extents and independent checks. Static analysis and offline Rust tests only.

## Observations

[Selected instructions](instructions.txt) use ELF VAs. At 0x5a04f29..0x5a04f59
the two lengths must agree and the chain byte must be 3. The call at 0x5a04fe9
precedes both zero-count branches. The loop carries a position alongside each
32-byte metadata copy at 0x5a05218..0x5a05231. There is no distinct-key count
in this guard. Preserve the existing slice length and positional semantics.

The incoming clock at nested +0x38 travels through stack +0x1f8 to RDX, then R9.
Even when 0x54838b0 skips clock rotation, EAX still holds the incoming date,
and 0x5483924 loads the incoming seconds and nanos. The year is signed, the
ordinal occupies bits 4..12 and the epoch offset is 719163 days. The multiplier
0x431bde83 and shift 50 truncate nanos to milliseconds. Signed nonpositive
totals become zero. Both unsigned DIV widths compare the quotient with
[S+0x41a0] and only a larger value reaches 0x54839f0. The period comes from
[S+0x4198]. The [named writer and raw visitor](../../RE-009-node115-rmp-exchange-bucket-guards/README.md)
identify this pair as Exchange slot 33, `begin_block_logic_guard`.

## Evidence

Change types: non-ui

Proof of change: Two empty blocks with identical initial clocks ahead of both
inputs must differ after 999 and 1000 ms with a 250 ms period and prior bucket
3. The base collapsed them. A subsequent pair of equal rows at 1000 ms leaves
both states at the same bucket. The additional callback check covers count
rejection, two retained equal rows, pre-epoch clamp, leap and common centuries,
fraction truncation, a wide divisor and an unsigned maximum.

Test results: [Before](before.log) shows two regression failures. The first
scratch build lacked the source include from node115-base. Linking that existing
directory in ignored work/ resolved it. [After](after.log) includes all three
focused tests and the crate totals. Host LZ4 is absent. The pinned compiler
rerun and repository-wide checks are left to integration.

Runtime logs: The logs retain test output and exit codes with compile chatter
omitted. Run at repository root using an unused scratch directory.

```bash
sha256sum artifacts/node/115/hl-node
python3 -B research/work-items/RE-009-node115-abci-apply-block-guards-and-history-prune/verify.py --self-test
python3 -B -c "import sys; sys.path.insert(0,'research/work-items/RE-009-node115-rmp-exchange-bucket-guards'); import verify; verify.native()"
for r in 5a04e71:5a04eab 5a04f29:5a04f5f 5a04fd6:5a04ff3 5a05119:5a05132 5a05218:5a05236 5483861:54839f7 5483a24:5483a7d 5483b15:5483b2e; do
  objdump -dw -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node | grep '^ ' | sed -E 's/ <.*//;s/ +$//'
done
export CARGO_TARGET_DIR="$PWD/work/3923/target"
b=work/3923/base
mkdir -p "$b"
git archive bfea22c21ce8bed0901fc32c44b49961e02ed5a5 src/node115-abci | tar -x -C "$b"
for crate in node115-base $(awk -F'"' '/^name = "node115-/{print $2}' src/node115-abci/Cargo.lock); do
  if test "$crate" != node115-abci && test -d "src/$crate"; then ln -s "$PWD/src/$crate" "$b/src/$crate"; fi
done
# Exclude the third test, which reads the new field directly.
sed '/^fn compact_begin_bucket_precedes_duplicate_rows/,$d' src/node115-abci/tests/checkpoint_execution.rs | head -n -1 > "$b/src/node115-abci/tests/checkpoint_execution.rs"
cargo +stable test --locked --offline --manifest-path "$b/src/node115-abci/Cargo.toml" --test checkpoint_execution compact_begin -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test checkpoint_execution compact_begin -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/node115-abci/Cargo.toml
```

## Limits

The Rust projection updates the guard before the first callback. Native code
stores clock and height first. For a zero period native DIV faults, so the
fixture returns ZeroBeginBlockPeriod before mutation instead of modeling a
faulting process. Two earlier zero-filled synthetic images now supply a valid
period. Legacy inputs without an incoming clock skip this transition.
No compiled match, full root parity or gate is claimed. The next question is
which state changes in the conditional helper at 0x54b66b0 follow a new bucket.
