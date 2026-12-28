# RE-001 #3914 · Uncapped BOLE retry selection

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. No execution of the capture.

Does the withdrawal simulation at `0x2bb52a0..0x2bb68d6` reuse a single
maximum? The previous [operand relations](../RE-001-node115-bole-three-attempt-selection/)
showed a fresh call on each attempt. The exchange withdrawal implementation
previously evaluated the maximum once, including when computation itself
failed. [The Rust helper](../../../src/l1-shared/src/state_guards.rs) now
calls the maximum again before each retry, and
[the withdrawal caller](../../../src/exchange/src/backstop_withdrawal.rs)
distinguishes status refusals from terminal faults. A fixed snapshot with a
pure, successful maximum lookup can give the same amounts under both
implementations. The varying inputs below test the call contract.

## Independent replay

[verify.py](verify.py) uses the repository's offline x86 interpreter to follow
the prologue, descriptors, selection, scaling, retry branches, publication
and epilogue. The input is a synthetic zeroed capture with a canonical
Option flag and quantity, plus a synthetic user. Three substitutions bound it.

* The call to `0x2bba100` at `0x2bb54ab` receives a supplied result. Negative
  base entries in [vectors.tsv](vectors.tsv) encode an error byte. These
  errors follow the actual branch at `0x2bb54b9` without an attempt.
* At `0x2bb55d4`, record R14 and skip the inner accounting to the join
  `0x2bb598a`, supplying R15 and CL. Tags 0 and 2 stop, tag 3 retries for
  an absent amount. CL marks the attempt ordinal starting at 21, so the
  final saved result can be distinguished. No other payload byte is asserted.
* At `0x2bb59b0` and `0x2bb680c`, model the 255- and 272-byte copies in
  fixture memory. No native calls run.

In the absent case, the three successful maximums 10000, 20000 and 30000
give quantities 10000, 19800 and 27000 after two refusals. The unscaled
attempt preserves u64 values above binary64's exact integer range. The
two retries use binary64 multiplication with truncation. The factor limit
loaded at `0x2bb54f5` from `0x4590b8` is **1.01**, correcting the earlier
packet's upper bound of 1.0. Only 0.99 and 0.9 occur in these retry descriptors.
The Rust interface takes no user-supplied factors.

The [Rust tests](../../../src/l1-shared/tests/bole_retries_115.rs) compare
the lookup count, sequence of amounts and final marker for all 75 cases.
Four altered instruction operands change 35, 49, 32 and 28 cases respectively.
The distinction between a terminal fault and a returned status follows
the exchange adapter. It is not an additional wire tag. Raw tag 4 and
noncanonical Option words are outside the typed interface.

## Limits and replay

The interpretation does not verify the reserve mutation or prove that the
maximum can change between retries in a live node. The complete 5,686-byte
function remains unmatched. No byte window or acceptance gate changes.

```sh
d=research/work-items/RE-001-i3914-bole-retries-115
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/verify.py"
cargo +1.95.0 test --locked --offline --manifest-path src/l1-shared/Cargo.toml --target-dir work/target
cargo +1.95.0 test --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/target --test backstop_withdrawal --test backstop_repayment --test backstop_trading
```

[Offline results](offline.log) include the interpreted mutations and the
Rust test output. The withdrawal suite reads 940 fixture rows.

## Compiled closure and reserve lookup

The independent [sibling simulation](../RE-001-i3914-bole-three-attempt-5491190/)
inlines its retry closure. [The source patch](attempts.patch) nests the single
attempt inside the loop closure, orders its captures, outlines the loop and
marks the direction error path cold. [build.py](build.py) applies this only
in a fresh copy and uses the sibling's object reader. The additional LLVM
dead-store elimination limits are probe settings. The production settings
are unknown. Two fresh builds reproduced [the three bodies](attempts.bin)
and [all 55 caller relocation records](relocations.json).

The 5,686-byte caller still differs. At offset `+0x98` the target stores
3 at `rsp+0x538`. Rust starts the descriptor at `rsp+0x540` with 0. The
first differing byte at `+0x9c` precedes the first compiler relocation
at `+0x20c`. The save point also moved from `+0x6ea` (CL) to `+0x4ba` (AL).
Both searches match their entire target FDEs without masks. These are
existing Foundation windows. This comparison adds no coverage.

[compare.py](compare.py) interprets the two images separately. For Rust it
resolves five direct calls and seven RIP-relative operands from the object,
checking the literals against the node. It intercepts the maximum, copies
and equity result. The remaining relocations are outside the evaluated
behavior, including a location pointer passed to the equity stub. There is
no comparison of exception paths or successful balance mutation.

The original 75 cases agree on lookup count, quantities, final tag and
marker. Another 416 cases follow the actual reserve lookups through an
empty map, a tree with an internal key and two leaves, and a contiguous
or wrapped deque. Keys 0 through 24 and u64::MAX cover all 11 stored keys,
gaps and extremes. Inputs are absent, zero, one and u64::MAX.

* A missing reserve returns error 9 even for zero. A present reserve with
  zero returns tag 2 after one search. Its payload is unspecified.
* For positive amounts the first lookup supplies the sum at reserve offsets
  24 and 32. The second supplies the same reserve address to equity.
  A supplied equity failure identifies the last attempted result.
* Tree values have stride 176 and keys start at node offset 0x798. Deque
  records have stride 184 with the reserve at offset 8. The interpreter
  detected a separate eight-byte stride change at each of the four sites.
  Four retry mutations affected the same case counts in both images.

Run from the repository root with a fresh build directory. The
[paired log](paired.log) includes the build digests and interpreted checks.

```sh
d=research/work-items/RE-001-i3914-bole-retries-115
python3 -B "$d/build.py" --check work/retry-rebuild
python3 tools/run_tests.py tests --only tests/test_l1_shared_bole_retries_115.py
```

## Full single-position attempts

[accounting.py](accounting.py) removes the maximum and inner-result
substitutions for one token, one occupied position and equal clocks.
It enters the actual 0x2bba100 with a zero target discriminant and zero
class and skip bytes. The matching [maximum probe](../RE-001-node115-bole-max-amount/)
describes this limit class. The call at 0x2bb54ab returns at 0x2bb54b0
in both builds. The replay reads each returned base or error before
scaling. It follows accounting, direction, accrual, retry and final
publication. It includes the [same clone allocation, release, memcpy
and report hooks](../RE-001-i3914-bole-quote-115/verify.py) used by the
standalone quote checks. A 40-byte clone must be live exactly on success.

The two interpreters use distinct code maps. The compiled caller still
uses its two compiled reserve searches, with their addresses translated
to the corresponding node entries only when comparing visit order. It
uses node helpers for the remaining calls on these paths. Each literal
is mapped from the compiler output. An initial experiment without these
mappings made the second attempt read the wrong scale. The case with
a supply bound of 100 and zero cash then stopped after one attempt
with code 2. Both images with the correct mappings give 100, 99, 90
and final code 16. Twenty unresolved fields remain, including cold code
and diagnostic locations. Their addresses are outside mapped memory.
The saturation hook counts notifications without reading the location.

[The replay](accounting.log) agrees on all 880 inputs, including the
ordered 16,467 helper visits, 163 maximum calls, every attempted amount,
status, refusal byte and notification count. For each of 425 successes
it compares the first 273 output bytes and the full cloned position.
This includes the four bytes after the timestamp on this path. The same
fill is used for both stacks. No general equality of padding is assumed.
The other outcomes are 122 no-ops and 333 refusals. Flipping the rebuilt
bound branch from greater-or-equal to greater changes 66 outputs. Reducing
either retry factor changes 11 outputs apiece.

* At the default class, a computed borrow is refused. An explicit
  quantity skips the maximum and may borrow from a solvent reserve.
* With 200 shares already at the pool limit of 200 and index 10¹⁴, a
  computed supply gives zero. Explicit supply of 1 succeeds and leaves
  201 shares. The bound on the original operation still applies.
* For repayment with 100 shares, total 100 and cash u64::MAX minus 95,
  the maximum is 100 three times. The last attempt succeeds at 90,
  leaving 10 shares and a carried amount of 10.

[The independent Rust projection](../../../src/l1-shared/src/bole_quote/uncapped.rs)
uses the [reserve update](../RE-001-i3914-bole-update-115/) and the retry
selector. Its [test](../../../src/l1-shared/tests/bole_uncapped_115.rs)
checks [the fixture rows](accounting.txt). The last two columns are
maximums (negative for an error) and actual attempted quantities. A dash
indicates an empty sequence. The projection distinguishes successful
changes, no-ops and refusals. It omits exact error bytes and notification
counts. Minimums use equal token and size decimals. Multi-token states,
nonzero elapsed time, new positions, arbitrary metadata and unwind paths
are outside this replay. No change to the caller's byte-match status.

```sh
d=research/work-items/RE-001-i3914-bole-retries-115
python3 -B "$d/accounting.py"
python3 tools/run_tests.py tests --only tests/test_l1_shared_bole_retries_115.py
cargo +1.95.0 test --manifest-path src/l1-shared/Cargo.toml --locked --offline
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Clock changes inside a retry

At 0x2bb62de the caller reloads the pool collection from the input at
+0x20 and reads its fee rate at +0x20. It passes the changed reserve,
the clock copied from input +0x38, and that fee rate through GOT
0x64e7828 to 0x36a0200. It checks the difference in funds **after**
this call. An unsuccessful interest calculation can still leave a valid
transfer. For instance, an interval a millisecond over a Julian year
keeps the old reserve clock and leaves pending fees unpaid.

[accrual.py](accrual.py) runs the same two caller images as accounting.py.
On the rebuilt side it also takes the [compiled interest object and
bindings](../RE-010-node115-exchange-accrue/), checks the hash, resolves
17 four-byte compiler fields at the same virtual addresses and requires
all 1,709 linked bytes to match. The inputs are the same single-position
layout, 100 shares held on each side and totals 200 on the active side
and 100 on the other. The older clock is 2024-01-01 at second 100.
The tests include a one-nanosecond change within the same millisecond,
a backwards step and both sides of 31,557,600,000 ms. The fee rates
above scale are arithmetic controls. No claim about accepted live settings.

[All 966 trials](accrual.log) agree through 27,326 helper visits, including
767 entries into accrual. The comparison adds the 176-byte input record,
12 clock bytes and rate at every such entry. There are 722 successes,
160 no-ops and 84 refusals. Of 632 successes with distinct input clocks,
358 publish the new clock and 274 keep the old one. With cash u64::MAX
minus 95, computed repayment, fee rate one quarter and the exact year,
the first two trials are discarded. The third repays 90, leaving 110
borrow shares in the reserve and indices 200000000000000 and
182500000000000. Each accrual receives the original clock.

Changing the compiled caller's fee offset from +0x20 to +0x28 changes 74
returned results at the exact year. Changing the interest helper's year
comparison from unsigned greater to greater or equal changes 62. These
counts use only the outcomes and published bytes, excluding the traces.

The [Rust caller](../../../src/l1-shared/src/bole_quote/uncapped.rs)
accepts the accrual operation separately so the existing exchange
implementation can supply it. The [integration test](../../../src/exchange/tests/bole_retry_accrual_115.rs)
uses that implementation with a fresh trial record and compares the
[fixture rows](accrual.txt), including the number of calls, both indices
and published clock. The earlier caller mismatch and unresolved fields
remain. This adds no comparison window or gate credit.

```sh
python3 -B research/work-items/RE-001-i3914-bole-retries-115/accrual.py
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline --test bole_retry_accrual_115 --test backstop_withdrawal
```

## Class-zero position valuation limit

RE-001 #3914, baseline 0568940ceac, same #115 target. Does the
[portfolio cutoff](../RE-001-i3914-bole-quote-115/portfolio.py) also
stop an uncapped withdrawal before its first attempt?
[limit.py](limit.py) interprets the original 0x2bb52a0 and the linked
Rust closure above with the same real 0x2bba100 and 0x2bbc750 helpers.
The trace requires 0x434f790. With price 100 and unit indices it varies
one debt or supply at a time and repeats with absent and 50% LTV.

One below u64::MAX / 100 the three maximums are 100 for the debt
experiment and 1,000 for supply. The artificial reserve imbalance
causes later failures, so the [log](limit.log) records all three
attempts. At equality and one above, each of the three lookups returns
error 7 and the attempt list stays empty. All twelve cases agree across
both callers. The Rust uncapped_maximum test checks the initial values
and refusals. This does not establish the meaning of later error 16.
The earlier interpreter assumptions, unresolved fields and gaps remain.

```sh
python3 -B -m unittest discover -s tests -p test_l1_shared_bole_retries_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/l1-shared/Cargo.toml --test bole_uncapped_115
```
