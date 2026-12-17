# RE-005 #3911 | Which bytes survive a TCP report?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tests used main `b8cd80bb81f82a8a8ddd4bb9a23e6ea929b11457` and the two
local revisions below. Refresh to `9264215395c63b171c9e153bd90e95a3ecf19349`
left net-utils unchanged. The [earlier sampler](../../RE-012-node115-tcp-stream-polls/README.md)
established saturating subtraction. Here an actual wrap is followed across
shared handles, consecutive snapshots and both JSON row paths.

## Evidence

[target.log](target.log) selects instructions from the displayed ELF VA
ranges. FDEs bound inspection only. The two lock adds at 0x5ab3a80 and
0x2b7af90 operate modulo 2^64. The report uses three separate pointers.

* At 0x478151f and 0x478155c each zero goes to offset 16 of a separate
  allocation. At 0x478160e..0x478161b the 32-byte bucket holds the key,
  both pointers and a timestamp handle. The existing-entry jump at
  0x47814c5 joins the same three retains and pointer copies. The locked
  increments there address offset zero, distinct from the byte counts.
* Both iterator arms select the key at bucket end minus 32 and pass end
  minus 24 to 0x47812c0. The timestamp changes under its own lock before
  the byte loads. At 0x478139c..0x47813ab the first count C is sampled
  once and copied to the second slot after loading old baseline B.
  SUB and CMOVAE select C−B for unsigned C >= B, zero otherwise.
  Thus a smaller wrapped C loses this interval's delta. A later increment
  survives for the next sample even if it lands between load and store,
  since the store targets B. No atomic time/count pair or wrap count is
  available here. Crossing bit 63 alone preserves the delta.
* At 0x5c8422f..0x5c84247 the helper compares signed seconds then unsigned
  nanoseconds on equality. Earlier time reverses arguments and flips the
  zero tag with the 16-byte mask at 0x453aa0. The nonzero tag skips
  elapsed conversion at 0x4781370, leaving +0. Equal time also yields
  zero. Both baselines still advance. With ordinary masked IEEE exceptions,
  division by zero gives NaN for zero delta and +infinity for positive delta.
* The first and later stores at 0x477d575 and 0x477d5c9 place the rate
  at row +8. The [poll](../README.md) releases the registry before passing
  the vector to 0x476f920. Its copy at stack +0x68 lies 16 bytes into
  the tuple handed to 0x47742b0. That offset feeds 0x47775c0. After
  clearing the sign bit, the first row accepts through 0x7fefffffffffffff,
  later rows strictly below 0x7ff0000000000000. Both other paths write
  `6e 75 6c 6c` (null). A positive-duration wrap instead yields numeric zero.

## Offline comparison

[report.rs](report.rs) adds one test to a disposable copy for access to
private counters. It uses Cursor and Vec streams, reads back both actual
timestamps for exact rate checks and serializes the sorted payload.
[report.log](report.log) shows four snapshots passing in both profiles.
After a five-byte request from MAX−2 the count and baseline are 2.
Reopening the same endpoint retains 2, then reports five on reaching 7.
The other direction crosses bit 63, then separately wraps with an injected
future baseline. Both nonfinite rows become null and the next sample recovers.

[adapter.rs](adapter.rs) runs each prior adapter separately over loopback.
[adapter.log](adapter.log) retains the negative and positive runs. In dev,
both directions panic at peer addition or, with the same total split across
two IPs, at aggregate addition (tcp.rs lines 174/175 and 178/179). Release
passes all four wrap checks. The adapter's explicit reset clears maps and
totals. This differs from advancing a per-port, per-direction baseline.
The target provides no aggregate overflow contract here. No TCP fix applied.

## Reproduce

From the repository root with the local commits and make fde-index output.
GNU binutils 2.42, Cargo and rustc +stable 1.97.1. Disassembly retains
selected rows without symbol suffixes or trailing spaces. Cargo logs keep
test output starting at Running. The first lib build lacked three relative
fixtures in the scratch tree. Linking research there resolved it.

```bash
set -eu
P=research/work-items/RE-012-node115-tcp-reports/counter-wrap
B=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $B" | sha256sum -c -
while read -r a b; do
    grep "^$a[[:space:]]$b" work/index/node-115-fde.tsv
    objdump -dw -Mintel --start-address="$a" --stop-address="$b" "$B"
done < <(grep '^0x' "$P/target.log")
for a in 453aa0 458d50 4599a0; do
    objdump -s --start-address=0x$a --stop-address=$((0x$a+16)) "$B"
done
export CARGO_TARGET_DIR=$PWD/work/wrap/target
for pair in report-base:b8cd80bb81f82a8a8ddd4bb9a23e6ea929b11457 \
            inbound:b80b8a25c5b7b613340f0c463a24c372caef0547 \
            outbound:8967b557ab7251e2109c64445a36e67fa12a74fb; do
    dir=${pair%:*}
    root=$(mktemp -d work/wrap-XXXXXX)
    git archive "${pair#*:}" src/net-utils/{Cargo.toml,Cargo.lock,src} | tar -x -C "$root"
    for dep in "$PWD"/src/*; do
        [ "${dep##*/}" = net-utils ] || ln -s "$dep" "$root/src/"
    done
    crate=$root/src/net-utils
    ln -s "$PWD/src/net-utils/vendor" "$crate/"
    ln -s "$PWD/research" "$root/"
    test_cmd=(cargo +stable test --locked --offline --manifest-path "$crate/Cargo.toml")
    if [ "$dir" = report-base ]; then
        cat "$P/report.rs" >> "$crate/src/tcp/asynchronous/logs.rs"
        for profile in dev release; do
            "${test_cmd[@]}" --lib --features tcp-client,tcp-reports --profile "$profile" -- wrap_to_report --nocapture
        done
    else
        mkdir -p "$crate/tests"
        cp "$P/adapter.rs" "$crate/tests/"
        "${test_cmd[@]}" --test adapter --profile dev -- "$dir" --test-threads=1 || test "$?" = 101
        "${test_cmd[@]}" --test adapter --profile release -- "$dir" --test-threads=1
    fi
done
```

Synthetic boundary inputs only. No observed clock regression, real-world
wrap frequency, eviction policy, writer durability or source memory ordering
inferred. No captured execution, binary match, masks or gate change.
Next check whether other registry users remove idle entries.
