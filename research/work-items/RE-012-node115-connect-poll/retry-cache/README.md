# RE-005 #3911 · When does the queued sender check the argument cache?

Transport, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Rust checks on `f23a17c10d01ff4f31ef47f05e59c72d0c494502`. The
[original client](client-before-retry.txt) already implements the two-second
delay and cutoff. Its hash is pinned by the parent comparison, so the
parent manifest now points to this exact snapshot with the same checksum.

## Evidence

[ELF VA excerpts](target.log) from the [outbound worker](../../RE-001-node115-consensus-outbound-age-gates/README.md)
in the consensus caller, implemented in `src/net-utils/src/tcp/client.rs`.
The FDE bounds delimit the export. RBX holds worker state.

* Dial error at 0x5a7fc37 and write error at 0x5a7fe68 both compare
  +0x140 with the absent nanoseconds marker 1,000,000,000. A prior
  failure skips the cache check. Both paths still sample the clock,
  replace +0x138/+0x140 and then release the error. This restarts
  the cooldown even when the cache check was skipped.
* Dial success at 0x5a7fc72 always checks +0x18 of cell 0x64f01c0.
  Only after this check does 0x5a7fc80 test failure history and +0x158.
  Either history installs the saved dial start at +0x148/+0x150.
  Initial success skips this copy. Both set +0x158, clear the failure
  marker and zero +0x160, rearming the next first-failure check.
* The three nonzero Once branches pass the same cell, vtable and
  Location through slot 0x64df9f0 and rejoin before those updates.
  Relocations bind the [Once helper](../../RE-005-node115-lu-lazylock-value/README.md)
  and [argument initializer](../../RE-005-node115-build-mode-arg-selection/README.md).
  Hence the Rust uses the existing cached_arguments accessor. Counts
  below measure checks, not repeated initialization. No use of the
  returned string in the retry decision was observed.

## Offline replay

Final base `dc832dfa56c500fcb5f706ae02afcdc1b0f19325` retains the same client.
The library check and both focused profiles passed again after refresh.

From root after make index fde-index, Bash and GNU binutils 2.42.
The export drops symbolic suffixes and trailing whitespace only.

```sh
set -eo pipefail
bin=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $bin" | sha256sum -c -
sha256sum "$bin"
objdump --version | head -1
grep '^0x5a7f6f0' work/index/node-115-fde.tsv
readelf -Wr "$bin" | grep -E '^0+(63fe268|63fe270|64df9f0|64f01c0) '
objdump -d -Mintel -w --start-address=0x5a7f6f0 --stop-address=0x5a8024b "$bin" |
awk '/^ 5a7f7a6:/,/^ 5a7f7c1:/; /^ 5a7fc1a:/,/^ 5a7fcc0:/; /^ 5a7fe63:/,/^ 5a7fe9f:/; /^ 5a80015:/,/^ 5a80050:/; /^ 5a80068:/,/^ 5a800e3:/' | sed 's/ <.*$//;s/[[:blank:]]*$//'
export CARGO_TARGET_DIR=$PWD/work/retry3911/target
m=src/net-utils/Cargo.toml
cargo +stable check --locked --offline --manifest-path "$m" --features tcp-client --lib
cargo +stable test --locked --offline --manifest-path "$m" --all-features --lib tcp::client::retry_tests
cargo +stable test --locked --offline --manifest-path "$m" --all-features --release --lib tcp::client::retry_tests
for t in node115_consensus_outbound_age_gates build_mode_arg_selection lu_lazylock_global_static; do
  python3 -B -m unittest discover -s tests -p "test_$t.py"
done
```

[Offline excerpts](offline.log) include versions, source hashes, the original
empty filter, 3/3 tests in each profile and 27 static checks. The static
suites ran before refresh at `4b57a642b8a5a6c88d9ce2615250aa4c0107a62d`
against the same artifact. With `--features tcp-client` in place of
`--all-features` the debug test build fails on both refreshed base and
patch at ip_semaphore/tests.rs:275. The test reads a field gated by
tokio-permits. The library check passes. No semaphore changes.

[Negative runs](negative.log) use the same debug command and synthetic
times. Each change to the final client was applied separately and reverted.
The no-check control keeps the test seams but omits both cache calls as
on base (3 failures). The other controls each fail one test. Repeat makes
the failure guard unconditional, late-clock samples now before the guard,
and late-reset moves the success check after the drop reset. The panic
probe checks ordering without poisoning the process cache.

No sockets or captured execution. Cache callbacks are injected at the
private transition boundary. Poll integration, unwind cleanup and rebuilt
worker bytes remain unverified. No normalization or gate credit. Next
trace the worker cleanup on a failed Once initialization.
