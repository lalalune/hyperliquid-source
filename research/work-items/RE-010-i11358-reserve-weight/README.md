# RE-010 #11358 and #11361 · Request weight in named state and Info replies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. Addresses are ELF virtual addresses.

## Implementation boundary

After the first revision, another worker posted [#69397](https://github.com/lalalune/hyperliquid-source/pull/69397).
Both implemented arm 66 using different local ledger formats. The
other implementation handles incomplete user membership conservatively.
The [earlier prototype](https://github.com/NubsCarson/hyperliquid-source/commit/251fad1b6e68104a630f7030c6bf64501007b872)
treated a missing usage row as enough to decide 0x36, even when the
local history might be incomplete. This revision leaves the payment
handler and its ledger format to #69397. It retains the independent
Linux comparison and implements the separate named-file read path.
It does not depend on #69397 for named-file replies.

On the base, a named start preserves the spot and perpetual records in
the file but the Info route uses only trading ledgers. Its first reply
in the new test has `cumVlm` 0.0 and a cap of 10,000. The file actually
supplies enough volume to saturate the unsigned sum. On a named start,
the new reader builds a sparse per-engine table of volume and reserve
after checking the file digest. Failed reads can be retried. The live
charged weight is read again on every query. Neither the cache nor the
queries enter the engine's state root.

This assumes the current set of actions admitted after a named start.
Admitting a future fill or reservation purchase on this path also
requires advancing its cached input. The first query reads and decodes
the file. A missing or invalid source fails the query. The public CLI
restrictions for partial state and ordinary trading reads are unchanged.

## Budget evidence

[budget.py](budget.py) builds a synthetic two-house input from the
[named clock fixture](../RE-012-i11358-state-file-clocks/clocks.rmp).
A second house exercises the fold only. No second market is traded.
The writer must first reproduce the entire input from the reader.

* 0x2a3c067 calls 0x2b91990. The selected branch of the timed
  [request reader](../RE-012-i11361-user-rate-limit-fields/README.md)
  runs from 0x2a3c03c up to 0x2a3c0b8. The script supplies the stored
  result pointer and continues at 0x2a3c45d through the stores ending
  at 0x2a3c484. Lock acquisition, release and timing telemetry are
  outside this slice.
* The read-side layout keeps spot at +0x3f0 and moves the house vector
  and usage table to +0x1330 and +0x14d8. The script supplies these
  views only inside the interpreter. An earlier whole-address shift
  was wrong for spot. No native memory enters the Rust candidate.
* 0x2a8b0a0 adds the scaled fields of each perpetual DEX and spot.
  0x2b91a56 also reads +0x60 of each perpetual user. This corresponds
  to `r` on that user, separate from `S.r` (raw volume) and the
  reservation in `ust.r`. All additions saturate. Combining inputs
  per user has the same result for these
  nonnegative saturating sums.
* 0x2b91aec and 0x2b91af0 read +8 and +0x28. The four public words
  are followed by a timestamp. The division at 0x2a3c0a7 converts
  volume to binary64 and divides by 100. The cap uses the integer
  quotient plus 10,000. The two differences saturate at zero.
* The resulting payload goes through the existing
  [selector and arm-22 writer](../RE-015-i3921-info-reply-bytes-115/verify.py).
  The 24 [rows](budgets.tsv) give the block's millisecond offset, user,
  total in cents, used, cap, surplus and full JSON body. Two noops
  of B decrease its surplus from 100 to 99 and 98. Rust checks all
  bodies and repeats the final eight over isolated loopback after a
  disk restart. Its two synthetic agent keys are added after checking
  the starting digest. No wallet or external endpoint is used.

## Independent payment comparison

[verify.py](verify.py) retains 29 [requests](actions.tsv) across three
sequences. The first probe expected 0x58c2300. Tracing the return
address showed 0x550fc03 instead. The verifier follows the actual path
from admission at 0x54848e0 and checks that 0x58c2300 stays outside
it. The budget scratch buffer includes its trailing 12-byte timestamp
and a canary after the 44 bytes written. Its first 32 bytes and every
earlier recorded value remained identical after adding that check.

| Site | Observation |
| --- | --- |
| 0x550fbdf..0x550fbec | Weight at or above 0x0ccc_cccc_cccc_cccc gives 0x154. Nonce rejection precedes this. |
| 0x55f5d08..0x55f5d40 | Look up the optional destination or the signer in the usage table. A miss in the complete native map gives 0x36. |
| 0x55f5d53..0x55f5d87 | Multiplication by 500 must fit. The same limit applies to the product. |
| 0x55f5da3 | 0x446bdd0 checks the original signer's withdrawable balance. Insufficient funds give 0x35. |
| 0x55f5de1, 0x55f5df9 | Debit 0x447db40 and route 0x4479590 with lanes zero and cost. Even zero creates fee-recipient rows. |
| 0x55f5e04..0x55f5e17 | The selected user's word at +0x28 increases by the weight, saturating at u64::MAX. |

Each action row gives the sequence, block index, payer, weight, optional
recipient, nonce offset, reply, balances of the payer, destination and
three fee recipients, and total fees. Two groups follow, one per user.
Each records both usage words and the four budget words. The initial
time is 1,704,164,645,838 ms. A dash means absent. The script supplies
the result of signer recovery to #115.

## Offline reproduction

From root with the read-only capture and vendored dependencies. Linux
x86-64, Python 3.12 and Rust 1.95.0.

```sh
p=research/work-items/RE-010-i11358-reserve-weight
(cd "$p" && sha256sum -c MANIFEST.sha256)
unshare -Urn python3 -B "$p/budget.py"
unshare -Urn python3 -B "$p/verify.py"
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
unshare -Urn bash -ec '
  ip link set lo up
  cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
    --test state_file_start -- named_request_budgets --test-threads=1
'
```

For the optional Linux comparison in a local integration with
`eeb449ede13621d17e4d7adc92adb7465248417d` from #69397, run
`bash "$p/readback.sh"` from that integration root. The script adds
[the portable reservation vectors](readback.rs) and a
[fixed-signature test](signed.rs) in a private mount namespace.
The sibling keeps its own ledger tests. The [prefix codec control](prototype_codec.rs)
belongs only to the archived prototype. Its original results remain
in that revision. Both sets of payment checks exercise the same 29
recorded transitions. The two formats are not interchangeable.

[Selected results](offline.log) include the old behavior, mutations,
unrelated account-class test failure and Linux integrations. This
comparison does not cover an unmodified full process, matching the
complete ELF, a real network sync or every protocol action. No
acceptance gate is requested. A next question is how named fills
change the third perpetual volume field.
