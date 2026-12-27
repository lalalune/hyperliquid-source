# RE-001 #3914 · BOLE reserve updates and failure writes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1975fae88d4. Static interpretation only. No gate or new window credit.

## Question

What happens to the amount and holding when the reserve change fails?
Can the two reconstructed quote callers use their compiled updates on
the same inputs as the node? [Earlier work](../RE-001-bole-reserve-update-5a0b300/)
established the layouts and the public and private call signatures.
[The earlier caller replay](../RE-001-i3914-bole-quote-115/dual.py)
used the original node updates. This experiment replaces those calls in
the interpreter with the matching independent Rust build for each caller.

## Results

[replay.py](replay.py) checks the [saved outputs](updates.txt) and
[offline log](offline.log). Each of the three FDEs and its rebuilt body
ran on 608 direct inputs. Each pair agreed on both caller words, report
count, success or failure, error byte on failure and all 176 result bytes
on success. The first row of each pair in updates.txt is the common
result of the two capped functions. The second is the uncapped result.
Zero in the code column denotes success. None denotes a discarded
reserve. Operations 0 through 3 are borrow, supply, repay and withdraw.
Both values of the skip flag are included. Some holdings deliberately
exceed the reserve total to test the order of error handling.

* With index 10¹⁴, amount 20, holding 10 and total 5, repayment writes
  amount 10 and holding 0 before failing the total subtraction.
  The two capped functions return 12 and the uncapped function returns 5.
* With the same index, amount 101, holding 100, total 200 and cash 100,
  borrowing fails with holding 201. The capped function reports 2.
* At index 10¹⁴ + 1, borrowing 1 with zero total and a maximal holding
  saturates the holding and reports once. A zero pool cap gives 3.
  With a maximal pool cap, converting the holding overflows and gives 12.
  Skipping the holder limit avoids that conversion. This orders the pool
  test before conversion of the holding.
* Changing the two strict user-cap branches to reject equality changes
  eight cases each. Rejecting a subtraction that leaves zero at
  0x5a0b7d0 changes 34 uncapped cases.

[The integrated Rust implementation](../../../src/l1-shared/src/bole_quote/update.rs)
separates these caller-visible mutations from the returned reserve. It
takes a callback for each saturated sum. The outer same-time quote keeps
the words local to the attempt and discards the notifications. Its direct
[test](../../../src/l1-shared/tests/bole_update_115.rs) checks the paired
rows, including unchanged fields. The names and the projection of the
reserve remain inferred. The public Rust implementation is separate from
the layout probe below.

## Byte and frame comparison

The private [compiler body](flag.bin) and [fields](flag.json) come from
the unmodified earlier harness. The other two use its checked-in records.
Both interpreters use the original virtual addresses. The probe places
only compiler output in its private code map, resolving four-byte compiler
fields to the observed GOT slots and source locations. The earlier check
also resolves the dynamic memcpy import. Every other byte stays as built.

| Start | Length | Raw equal | Relocation bytes | Differences outside fields |
| --- | ---: | ---: | ---: | ---: |
| 0x2bbf970 | 988 | 930 | 44 | 14 |
| 0x5a0b300 | 990 | 957 | 44 | 0 |
| 0x5a0b6e0 | 679 | 652 | 36 | 0 |

All 14 differences in the first body are one-byte displacements on
eight-byte accesses at RSP+16 and RSP+24. The decoder checks that every
access overlapping those slots uses the opposite displacement in the
node. No other substitution or stack mask is applied. Disabling stack
slot coloring and suppressing slot sharing separately both gave 991
bytes. Disabling stack symbol ordering gave 981. Varying likelihood
hints on reduction and cap branches did not reproduce the target.
All three object unwind programs have four extra trailing padding bytes.
The comparison reports padding separately. No ownership decision follows
from the caller or these arithmetic tests.

The two compiled quotes each used their compiled capped update 1,086
times and their compiled out-of-line drop 40 times over 1,272 trials.
The same comparison boundaries as dual.py apply, including its four-byte
timestamp tail exclusion, synthetic memory and allocator hooks, node
dependencies and unexercised relocation gaps. The direct update comparison
excludes no bytes of a successful reserve. No unwind execution, general
alias equivalence, multi-token coverage or whole-ELF identity is claimed.

## Reproduce

Rust 1.95.0 with ThinLTO and overflow checks, Python with pyelftools and
Capstone. From the repository root, choose a fresh output directory.
Running replay.py without --deps skips the rebuild and frame comparison.

```sh
base=research/work-items/RE-001-bole-reserve-update-5a0b300
d=research/work-items/RE-001-i3914-bole-update-115
build=$(mktemp -d work/update.XXXXXX)/build
python3 -B "$base/check.py" --rebuild "$build"
python3 -B "$d/replay.py" --deps "$build/x86_64-unknown-linux-gnu/release/deps"
cargo +1.95.0 test --manifest-path src/l1-shared/Cargo.toml --offline --locked
python3 tools/run_tests.py tests --only tests/test_l1_shared_bole_update_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
