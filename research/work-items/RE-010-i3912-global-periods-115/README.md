# RE-010 #3912 · Four global vote paths in each executor

Component action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2a91d94e07ab. Follow-up to the [main DEX paths](../RE-010-i3912-global-main-dex-115/README.md).
The [exchange consumer](../../../src/exchange/src/global_actions.rs) uses the
existing [wire types](../../../src/action-wire/src/user/nested/global.rs).
Static analysis only. No captured binary or chain action ran.

## Observations

The [writer table](../RE-005-node115-global-votes/selectors.tsv) supplies
the short names. [trace.py](trace.py) checks their literals and field operands,
then reads each signed dispatch offset for word minus 20 and follows its
instructions through the return tag, including both error exits for N.
All three FDEs use the same numeric bound. A value at or above
`0x0ccc_cccc_cccc_cccc` returns 0x154 and the rejected qword at output +8.
Success returns 0x1a2. Addresses are hexadecimal.

| Word | Key | 28cd7a0 | 538cd30 | 5397b50 |
| ---: | --- | --- | --- | --- |
| 58 | N | 28d01dd | 538f771 | 539a591 |
| 75 | gg | 28d040a | 538f999 | 539a7b9 |
| 83 | pp | 28ceeeb | 538e487 | 53992a7 |
| 130 | qqq | 28cd81d | 538cdad | 5397bcd |

**N.** The writer at 0x28ee05f passes vote +8 as s and +0x10 as j to
the same optional nonzero writer. Zero skips an update. The s store
at owner +0xdf8 occurs before the test of j. This write survives an
invalid j. A valid j updates +0xf00. The extended layout uses +0x1968
and +0x1a70. Field names stay literal pending integration with the
corresponding epoch state.

**gg.** The writer at 0x28ee371 takes i from +0x10 and s from +8.
After the numeric check, i chooses one of two adjacent pairs of period
words at +0x3370 and +0x3720 (+0x3ee0 and +0x4290 in the extended
layout). The first word is min(s, 172800) times 1000 and the second is
31,536,000,000 divided by the first, rounded down. Zero reaches a
hardware divide by zero before either store. The Rust model returns the
existing status-less DivisionByZero error. The same calculation serves bb.

**pp.** The writer at 0x28ed4cf passes the byte at +8. Zero rows
succeed. Every 0x510-byte clearinghouse receives that byte at +0x140.
The length is at owner +0x7d0 or +0x1340. For positive length n,
the high product and shift recover n−1 from (n−1) × 81. The multiplier
times 81 is 2^66 + 35. Even for the largest non-wrapping byte length,
the extra 35 × (n−1) is less than 2^66. Thus the scalar prefix writes
n modulo 8 rows. The remaining loop writes eight at a time.

The [risk step](../../../src/exchange/src/dex_risk.rs) interprets +0x140
as scanning every account. The native stores leave the +0x110 tree
alone. The Rust state holds this tree in funding.active_users when
filtering and risk.active otherwise. A mode change moves the set and
repeating a mode preserves it. No clearinghouse is required.

**qqq.** The field writer at 0x2281920 treats a zero first word as
absent. The present writer at 0x28e7110 writes n from payload +8 and m
from payload +0. The executor checks n before m and commits both to
owner +0x668 and +0x660 respectively, or clears the pair when absent.
A numeric refusal also copies n to output +0x10. The Rust error API
projects only the return tag and detail at +8. The absent pair's
inactive second word has no semantic value.

## Reproduction and limits

The [offline log](offline.log) lists the checks and addresses of 48
one-byte changes rejected after decoding the altered instructions.
[Tests](../../../src/exchange/tests/global_vote_fields_115.rs) cover
partial updates, conflicting invalid inputs, duration and numeric
boundaries, selectors, and repeated scan transitions on 0 through 25 rows.
Compiler warnings are omitted from the log. These branches do not supply
a complete executor comparison, unwind comparison, linked image or
identity gate.

```sh
p=research/work-items/RE-010-i3912-global-periods-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/trace.py"
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline \
  --test global_vote_fields_115 --test global_auction_115 --test global_main_dex_115 \
  --test global_actions --test funding --test risk_step_whole_115 --test cap_markets_vote_115
cargo +1.95.0 check --manifest-path src/exchange/Cargo.toml --locked --offline --tests
python3 -B research/work-items/RE-012-i3927-node-disabler-votes/verify.py
```
