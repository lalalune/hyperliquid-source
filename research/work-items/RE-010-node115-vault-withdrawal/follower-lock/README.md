# RE-010 #3925 • Follower lockup from vault seconds

Component vaults on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0476249acc76a02369fc7e607b1db1cd81f9bcb5. The relevant files
were unchanged since the first tests on a36dd65e75a1e806415596d785c67d3a2c53ac6b.

## Evidence

Change types: non-ui
Proof of change: FollowerMap<FollowerLockup>::lockup_until now converts vault seconds on a hit. Truncating to whole seconds fails both Rust regressions. Five single-byte changes alter interpreted expiries.
Test results: All 327 follower inputs, 2,048 exact ties and six exceptional values agree. All 79 vault tests passed in both dev and release. Both original packet tests passed.
Runtime logs: offline.log records tools, input hashes, ELF VAs, missing method, whole-second control and Cargo results. target.log records FDE hashes, static comparisons and control outputs.

### Observations

On a hit, 0x44acf02..0x44acf12 reads the packed start at follower
+0x24, then loads the double at vault +0x78. Slot 0x64e0f70 at
0x44acf18 resolves to 0x15ed960, also called at 0x44ab8e9 by withdrawal.
RAX seconds and EDX nanoseconds recombine into a wide count capped at
i64::MAX by 0x44acf41 and 0x44acf48. A miss writes epoch without
entering the conversion.

The RE-001-node115-vaults-behavior-followers controls deliberately inject
a duration independently of the input double. Replay keeps that experiment
and interprets the same cases through the duration and round FDEs too.
Of 287 hits, 117 return a different duration and 51 change the final expiry.
For example, row 29 supplies 86,400 seconds but injects a further 250 ms.
The converted expiry fraction is 500,000,000 ns instead of 750,000,000 ns.
All 40 misses skip conversion. The new TSV contains only differing final
timestamps, keyed by one-based data row in relationship_equity_helper_115.tsv.

### Implementation and comparison

The vaults crate shares the withdrawal conversion with the follower lookup.
The original injectable function remains available for the isolated tests.
At 0x15edacd and 0x15edb4d a half nanosecond rounds to even. Conversions
that fail retry in microseconds via the round slot at 0x64e1890. The finite
2^64 second case saturates to u64::MAX microseconds before the caller's cap.
An overflowing product returns zero.

The separate #18140 model agreed with both return registers for 26,645
static interpretations covering half ties and neighbors, both signs at
every exponent, product overflow and seeded qwords. Instruction reach
in target.log counts distinct decoded addresses. No coverage gate or
compiled identity is claimed. The only remaining hook on the follower
path is memcmp. Valid packed dates and synthetic vault storage are assumed.
No captured process ran. Clippy reported one existing argument-count
warning at src/vaults/src/amount.rs:382. No normalization masks.

## Reproduce

From the repository root with the authenticated artifact and cached crates,
using Bash, Python 3.12 and Cargo 1.95. The test logs retain result lines
and named lockup tests, excluding build paths and elapsed Cargo times.

~~~bash
d=research/work-items/RE-010-node115-vault-withdrawal/follower-lock
r=work/reviews01/follower
mkdir -p "$r"
python3 -B "$d/replay.py" >"$r/native.tsv" 2>"$r/replay.log"
cmp "$r/native.tsv" src/vaults/tests/relationship_equity_duration_115.tsv
cmp "$r/replay.log" "$d/target.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests/test_vaults_behavior_followers_115.py
args=(--offline --locked --manifest-path src/vaults/Cargo.toml --target-dir "$r/target")
cargo test "${args[@]}" --profile dev
cargo test "${args[@]}" --profile release
cargo clippy "${args[@]}" --test relationship_equity_helper_115 --no-deps
~~~

For the negative control, copy src/vaults/{Cargo.toml,Cargo.lock,src,tests}
into an isolated vaults directory, linking its six sibling path dependencies
to their repository paths. In that copy only, replace `crate::lockup_duration`
in followers.rs with `|s| Duration::from_secs(s as u64)`. The offline locked
`--test relationship_equity_helper_115` exits 101.

Next determine which persisted vault encodings preserve fractional seconds
before admission. This work leaves the dispatch adapter's integer field alone.
