# RE-012 #3927 — Which active record decides release?

Node-runtime, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Test base 3240379758632619ea308e82323e7eec46a61388 includes the public
version of cca46046d0016cfa0e5588d933afe3a65e56e4cd in 4c5b88c4754de8f7427b100bb1e5529cb68e224d.
The input trace from worker revision ffacd7bc9445dfac2d50c4dcb06d40896284156c
reproduced byte for byte with Python 3.12 and Capstone 4.0.2
(output SHA-256 64dd56498a27c428fe76394d5c83901df049c8fefb8a2bde9ac8b038b3b425d3).
Rechecked on 4b000571d4b5afbfdcd8ec96daedea6740a06959 with the same
node-runtime tree and the sibling active-match trace now on main.

## Evidence

ELF VAs in static.log. The overlapping immediates at 0x526bbea and
0x526bbfb spell quorum_verified. The boolean call at 0x526be13 supplies
R13B, masked to one bit at 0x526c03a and stored at +0x2d beside social
at +0x2c. The loader copies +0x2d at 0x50dcd08. The monitor loads AL
from rsp+0x18d relative to the result at rsp+0x160 and excludes tag 2.

At 0x5a3663c the active floor comes from input +8. Unsigned JB at
0x5a37a8e skips lower indices. The two PCMPEQB results at 0x5a37c9d
are ANDed before the 0xffff mask comparison. Any mismatch reaches
0x5a37a70 through 0x5a37cc0 or 0x5a37cd3. AL survives the comparison.

On a match, a set low bit (mask 0x01) at 0x5a381d7 skips the
deadline and social check. Both this path and social success at
0x5a389fa restore the saved index from rsp+0x428 into R15 and clear
EBP. The common BPL test at 0x5a38224 selects 0x5a3832a, which saves R15.
Both errors from the sibling deadline packet converge at 0x5a38b65,
replace R15 with the diagnostic, set BPL to 1 and take 0x5a38230 to
0x5a369dc. Neither rejection advances to a later candidate.

I infer a first-match decision over successfully decoded records in scan
order. In src/node-runtime/src/time_lock.rs, check_active returns None
for exhaustion and pairs the matching index with Release for inspection.
Only Allowed forwards the index in the target. This is a logical API.
Parsing, file access, clock sampling, hashing, diagnostic side effects,
native ABI and later publication remain outside this test. No captured
execution, normalized comparison, equivalence or gate claim. Next trace
the saved index after 0x5a3832a.

## Reproduce

From repository root after make doctor verify and make index fde-index.
GNU binutils 2.42, selected ranges only, symbol annotations removed,
no masked bytes. FDE rows provide coordinates only.

```bash
python3 -B research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/alerter-inputs/active-match/trace.py | sha256sum
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump --version | head -1
grep -E '^0x(5a35f50|50dcaa0|526b810)' work/index/node-115-fde.tsv
for range in 526bbe7:526bc4e 526bdf4:526be2e 526c02f:526c03e 526bff1:526c004 50dcd08:50dcd0b 5a3663c:5a36646 5a37a70:5a37a90 5a37b27:5a37b4b 5a37c50:5a37cd8 5a381d7:5a38245 5a3832a:5a38332 5a38997:5a38999 5a38999:5a38a1e 5a38b51:5a38b75; do
  objdump -d -Mintel -w --start-address=0x${range%:*} --stop-address=0x${range#*:} "$elf" | grep '^ ' | cut -d'<' -f1 | sed 's/ *$//'
done
```

Rust and Cargo 1.97.1, existing lockfile. On the test base add only
src/node-runtime/tests/time_lock_quorum.rs and run the command below
without the last two test selections (before.log, missing imports,
exit 101). Apply the module change and run all three (after.log, seven
pass). Logs retain compiler errors or test results without build chatter.

```bash
cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir work/lock7/target --test time_lock_quorum --test time_lock_deadline --test time_lock_request
```

In a scratch checkout with work/quorum7 created, run the following in
a subshell. All four changes fail (control.log). Thread IDs, timings and
test order may vary.

```bash
set -e
f=src/node-runtime/src/time_lock.rs
w=work/quorum7
cp "$f" "$w/original.rs"
trap 'cp "$w/original.rs" "$f"' EXIT
for edit in 's/index < active/index <= active/' 's/\&record.binary_hash != binary_hash/record.binary_hash[..16] != binary_hash[..16]/' 's/if record.quorum_verified/if record.socially_verified/' 's/return Some((index, release));/if release == Release::Allowed { return Some((index, release)); }/'; do
  echo "$edit"
  sed "$edit" "$w/original.rs" >"$f"
  status=0
  cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir work/lock7/target --test time_lock_quorum -- --test-threads=1 >"$w/control" 2>&1 || status=$?
  echo exit=$status
  test "$status" = 101
  sed -n '/^running 3 tests/,$p' "$w/control"
  grep -q '^test result: FAILED' "$w/control"
done
```
