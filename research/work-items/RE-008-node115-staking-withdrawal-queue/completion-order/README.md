# RE-008 #3928 — staking withdrawal completion

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial source and reference checkout `4b57a642b8a5a6c88d9ce2615250aa4c0107a62d`.
Refreshed base `288408ed3119decafdfbf500a1eb99f958147ce8` left the
staking crate and this parent packet unchanged. Static ELF VAs only. [Batch 1](../../RE-008-node115-staking-identity-batch-1/README.md)
left both collectors opaque. This slice follows their normal paths, including
the pending-wei borrow that the previous Rust drain silently saturated.

## Observations and interpretation

* This is the CWithdraw path, separate from undelegation. At 0x2c69aa2 the
  caller reaches 0x3c3bbd0 via 0x64e7ea0, then 0x3c3bf30 calls 0x36cb770.
  Both pending lookup forms compare the user's count to four (0x36cb7db,
  0x36cb836). Five already queued gives 0x143. The accepted row goes at
  base + old length × 32. Earlier request checks are outside this change.
* 0x54bc798 skips the drain without the native token. 0x54bc80d calls
  0x3c3b790 via 0x64e7938. The split at +0x248 keeps equality (unsigned
  strict nanos comparison at 0x3d5c670). 0x3d70460 collects before
  0x3d5dfb0 debits. Iterator 0x3d6b810 advances the compact bucket head,
  or calls 0x390ae50 for tree traversal, and reads each vector forward
  in 32-byte steps. The four at 0x3d70517 sizes the allocation. At capacity
  0x3d706af grows it and loops, so the five-row admission limit does not
  truncate a payout batch.
* For +0x268, 0x3cd4de0 and 0x3f153c0 supply an entry with two zero words
  on vacancy (0x3f15421 and 0x3f15455 paths). Unsigned borrow at 0x3d6b9d1
  falls through 0x3d6b9d6, clears r12 and edi and calls slot 0x64e4ea8.
  Descriptor 0x6487478 relocates to 0x43f393, length 23, line 6, column 1.
  0x4524e40 reads the kind byte and first 20 descriptor bytes, hence the
  Rust sink receives kind 0, file and line. On return the iterator stores
  zero wei, decrements count with a zero floor and removes counts originally
  at most one. The row still reaches the debit pass.
* At +0x228 a short balance instead branches directly to the next row
  (0x3d5e15f). Successful rows compact forward. The [block caller](../../RE-010-i3929-staking-withdrawal/README.md)
  uses the returned length and calls 0x3bfa910 in order, stepping by 32
  until the end (0x54bca6c). No second count cap was seen on this path.

## Reproduction

From the repository root after `make index fde-index`, GNU binutils 2.42.
[trace.log](trace.log) contains selected instructions decoded from FDE starts
and data, with trailing whitespace stripped. FDEs bound decoding only.

```bash
(
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c - || exit 1
readelf -rW "$b" | grep -E '^0*(64e7938|64e4ea8|6487478|64e7ea0|64e6ad0) '
objdump -s --start-address=0x6487478 --stop-address=0x6487490 "$b"
objdump -s --start-address=0x43f393 --stop-address=0x43f3aa "$b"
for start in 2c697a0 3c3bbd0 36cb770 54b66b0 3c3b790 3d5c5d0 3d70460 3d6b810 3cd4de0 3f153c0 4524e40 3d5dfb0; do
  end=$(awk -v va="0x$start" '$1==va {print $2}' work/index/node-115-fde.tsv)
  objdump -d -Mintel -w --start-address="0x$start" --stop-address="$end" "$b"
done | grep -E '^ *(2c69aa2|3c3bf30|36cb(7d7|7db|7e0|832|836|83b|9db|9f2|9f5|9f9|a0e|a11)|54bc(791|798|80d|833|847|853|8b0|8f3|8fb|a66|a6c|a70|a78)|3c3b(7a0|7ac|80b|87f|893|89a|8c2)|3d5c(66d|670)|3d70(47f|517|51b|520|524|52a|5fc|606|610|616|61a|6af|6b9)|3d6b(834|83a|83e|842|89f|8c3|8ca|8d7|8fd|995|9be|9c6|9cb|9ce|9d.|9e.|9f.|a00|a04|a17|a5c)|3cd(4f61|5009|500d|502d|5030|5066)|3f15(3d3|3d6|421|423|425|451|455|458|466)|4524e(7e|81|8d|a2)|3d5e(010|014|019|15a|15f|165|185|188|190)):'
) | sed 's/[[:space:]]*$//'
```

Cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f), stable debug defaults.
[Before](before.log) and [after](after.log) retain the test output from
`running 2 tests` onward. For the baseline only, copy the new test into
the original checkout and append this adapter to expose the old payment-only
method under the test signature. It ignores the sink. No production edits
were made for that run.

```rust
trait Baseline {
    fn drain_mature_withdrawals_reporting(&mut self, now: JailingTime, _: impl FnMut(u8, &'static str, u32)) -> Vec<QueuedWithdrawal>;
}
impl Baseline for WithdrawalQueueState {
    fn drain_mature_withdrawals_reporting(&mut self, now: JailingTime, _: impl FnMut(u8, &'static str, u32)) -> Vec<QueuedWithdrawal> {
        self.drain_mature_withdrawals(now)
    }
}
```

```bash
export CARGO_TARGET_DIR=$PWD/work/withdraw3928/target
cargo +stable test --locked --offline --manifest-path src/node115-staking/Cargo.toml --test withdrawal_completion_115
cargo +stable test --locked --offline --manifest-path src/node115-staking/Cargo.toml
```

Six same-time payments across two users passed before and after. The
corruption case failed before (exit 101, zero reports). Afterward the two
borrows for A and the missing summary for B produced three reports. C's
short balance alone produced none. Both tests and all 114 crate tests passed.

[checks.log](checks.log) includes the existing verifier failure and one of
four Python tests failing. The only differing field was Capstone 4.0.2 here
versus 5.0.7 recorded. The independent comparison below checks every other
field and runs the six facts and six controls on fresh records. No parent
records or environment changes. Python 3.12.3.

```bash
p=research/work-items/RE-008-node115-staking-withdrawal-queue
python3 -B "$p/verify.py" 2>&1 | tail -1
python3 -B -m unittest tests.test_node115_staking_withdrawal_queue 2>&1 | tail -5
python3 -B - "$p" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[1])
import verify as v
old = json.loads(v.RECORDS_PATH.read_text())
new = v.build_records(v.ElfImage(v.TARGET_BIN))
print('stored/live Capstone', old['capstone_version'], new['capstone_version'])
assert old | {'capstone_version': new['capstone_version']} == new
print('all other fields equal', len(v.check_facts(new)), 'facts', len(v.run_negative_controls(new)), 'controls')
PY
for i in 1 10; do
  python3 -B research/work-items/RE-008-node115-staking-identity-batch-$i/verify.py --static
done
python3 -B research/work-items/RE-010-i3929-staking-withdrawal/check.py
```

The reporting method models a returning sink. The payment-only entry point
discards diagnostics. No global recorder wiring, unwind behavior, full tree
helper proof, spot accounting reconstruction, runtime comparison or new
byte match is claimed. The corrupt summaries are synthetic controls. Whether
a valid upstream transition can produce such a mismatch remains open.
