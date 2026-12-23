# RE-011 #3922 · Which worker estimates gas and how does its search terminate?

Component `evm-rpc`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `979e2fa219541d989738686f494d3d5c00d0d557`. MIT.
Static evidence and a separate Rust arithmetic model. No gate change.

## Evidence

- Change types: non-ui
- Proof of change: [records.json](records.json) binds the two methods to different workers. [vectors.jsonl](vectors.jsonl) records 59 gas searches with synthetic driver replies. The [existing inventory](../RE-011-i3922-evm-rpc-function-inventory/README.md) assigns their adapters by callers. The new checks distinguish which method owns each adapter, what they share and how the estimate changes after each driver result.
- Test results: [check.py](check.py) checked 25 complete FDE digests, 65 binding records and six additional account lookup prefixes. Two builds of [estimate.rs](estimate.rs) agreed with all 59 internal replies and all 206 driver probes. The error converter was separately interpreted for 22 cases. Eight target controls and one Rust control passed.
- Runtime logs: [offline.log](offline.log). The Python interpreter reads the captured ELF as data. Only the independently authored Rust comparison program ran natively.

## Reproduce

From the repository root. Recorded on Darwin arm64 with Python 3.12.14,
Capstone 5.0.7 and rustc 1.95.0 (59807616e) with the Linux x86-64 target.
No Cargo graph or network access. The helper writes temporary builds under
TMPDIR and removes them on exit. Use `--write` only to refresh the two JSON files.

```sh
set -e
d=research/work-items/RE-011-i3922-pair23-B-estimate-search
mkdir -p work
TMPDIR="$PWD/work" python3 -B "$d/check.py"
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
```

The checker uses `tools/x86_115.py` for ELF, FDE, relocation and interpreted
instruction views. Capstone independently decodes each selected FDE from its
entry and checks instruction starts and lengths in the preparation and search
traces. In records.json, each FDE entry lists end VA, start file offset, length
and SHA-256. Each interpreted range lists start VA, exclusive end VA and raw
bytes. The 1,253 distinct instruction addresses and 7,527 bytes refer to the
union of the preparation, search and retry traces. They exclude delegated error
conversion. These are observed paths, with no claim of complete CFG coverage.

## Method attribution

Addresses are link-time ELF VAs. The checker verifies the two literal LEAs,
lengths, registration calls, four table loads and RELATIVE slots per method,
then the calls through lock helpers and shims. It checks both calls from each
shim to its adapter. The registration and task structures use the roles in
[permit routing](../RE-011-evm-permit-routing-115/README.md) and
[simulation jobs](../RE-011-i3922-simulation-jobs/README.md).

| Checked connection | eth_estimateGas | eth_call |
| --- | --- | --- |
| Literal / registration | 0x6023ed / 0x2d02a20 | 0x459618 / 0x2d02f60 |
| Callback / outer poll | 0x2d03ba0 / 0x2d062f0 | 0x2d03200 / 0x2d087e0 |
| Handler / factory | 0x2a225c0 / 0x2b3a8c0 | 0x2a2a0e0 / 0x2b3c190 |
| Task table / worker | 0x644a1e0 / 0x2b29f80 | 0x6449ab0 / 0x2b215d0 |
| Lock / shim | 0x29c87b0 / 0x2a52d40 | 0x29c1ee0 / 0x2a4dc20 |
| Adapter FDE | 0x2a07040..0x2a098a7 | 0x2a098b0..0x2a0acb9 |
| Preparation call to 0x2a04660 | 0x2a073de | 0x2a0a3a9 |
| Allowance call to 0x2a2fd10 | 0x2a0772e | 0x2a0a5cc |
| Driver calls to 0x2962aa0 | 0x2a07b38, 0x2a07dae, 0x2a08298, 0x2a08ce6 | 0x2a0aa67 |

Both workers pass `evm_rpc/src/evm_rpc.rs:466:34` at 0x644a990 to their
respective lock helpers. The two adapter FDEs belong to distinct RPC method
paths, and 0x2a04660..0x2a05ab8 prepares input for both. This supports their
B/B/C allocation under the inventory rules. The helper's original source
crate remains unresolved. The paths through generic helpers could include
inlined library code. No new count, exclusivity proof or allocator ownership
claim follows from these positive edges.

The estimate adapter clears request +0x90 at 0x2a072c4 before copying the
0x1e0-byte request into preparation. A separate interpretation from
0x2a04660 to 0x2a047ee shows that a nonzero tag skips lookup and preserves
+0x98. Otherwise 0x2a046d8 asks 0x294e890 for the 20 bytes at +0x1b3 when
+0x1b2 equals 1, or a zero key. A reply tagged 1 supplies its +0x48 word,
otherwise the word is zero. The helper sets the option tag to 1. The field
looks like an account nonce. Its name is an inference. The six fixtures supply
lookup replies with no owned code pointer. They do not exercise final release.

## Observed estimate decisions

The interpreter starts at 0x2a072ba with no state overrides. It supplies
the transaction returned from preparation separately from the prefix tests.
The upper limit at 0x2a0735e takes the smaller of the word at rsp+0x3f0,
the optional word at +0x488 when +0x480 is nonzero and 30,000,000. Further
minima apply the supplied request gas, allowance when present, and prepared
transaction +0xd8. The ceiling survives independently for retries.

When prepared +0x40 is zero and +0xfc is nonzero, 0x2a075c9 looks up the
destination. A missing account or equality with the two 16-byte constants
at 0x4537f0 and 0x452020 enables a 21,000 probe. Its successful result returns
21,000. A revert, an API error or a one-bit change to the compared bytes
reaches the ordinary upper probe in the recorded cases.

For successful upper probes, the labels spent, refund and floor denote
the three supplied result words at +0x50, +0x60 and +0x68. Their interpretation
is inferred from the arithmetic. The same three words start at +0x40 for
a revert and +0x38 for a halt. In the instructions at 0x2a08175..0x2a0821d
the nonnegative difference spent minus refund is raised to at least floor.
Call this net. The lower bound is net minus one, saturated at zero. The
trial is the integer quotient by 63 of 64 times (net plus retained refund
plus 2,300), with saturating unsigned additions and multiplication. Refund
is retained on equality and discarded when floor strictly exceeds the
difference. A trial equal to or above the upper bound is skipped.

A successful trial lowers the upper bound. A revert or halt raises the lower
bound. The first midpoint is capped at three times the latest net, with
saturation. In `trial_from_second_result` changing only the trial's words
moves that cap from 150,000 to 123,000. Subsequent midpoints round down.
For probes at 0x2a08ce6, nested API errors 9 and 10 update the upper bound,
8 updates the lower bound and 11 exits with an error.

The search returns the upper bound when the gap is at most one or the
binary64 ratio gap / upper is **strictly below 0.015**. At 0x2a08a8f the
threshold comes from 0x4596b0. The ordered comparison and JA at 0x2a08a9b
retain equality in the loop. With upper 20,000, a gap of 299 terminates,
300 probes 19,850 and 301 probes 19,849. In `adaptive` the supplied driver
accepts any value at least 77,000. After ten calls the result is 77,347.
The bound is therefore approximate even with that monotone fixture.

## Errors and comparison limits

An upper-probe API error 8 becomes 6 with its gas word. For a revert or
API error 9/10, a nonzero request option or either of the first two saved
request words enables a call to 0x2a05ac0. That helper substitutes the ceiling
at +0xd8 and calls the driver at 0x2a05af7. A successful retry returns error
17 with the original limit. A second revert propagates the retry's data.
The selected halt reasons 0 through 4 index 0x603028 and produce tags
17, 19, 18, 20 and 21. Both the retry and eth_call handler reference this table.

The checker bridges each 96-byte error output into the post-join input
registers and spill slots at 0x2a22dea. This explicitly assumes unchanged
transport across the asynchronous join. The error arm calls 0x5bdbf30 via
0x64e2238 at 0x2a22eba. The interpreter stops at 0x2a22ec0. It reuses the
[allocation and copy hooks](../RE-011-i3922-get-logs-limits/emulate.py) and
an inert Bytes release hook. Among 22 conversions, the binary revert
`ff0000aa` yielded code 3, message `execution reverted`, with JSON data
`"0xff0000aa"`. A retry returning `retry` after `test` yielded code 3,
message `execution reverted: retry` and data `"0x7265747279"`. The successful
retry after an initial 42,000 failure yielded -32003 and named 42,000.
The Rust probe checks internal replies and probe sequences. The converter
outputs are frozen target observations, outside that Rust comparison.

The constructor and drops are inert, clones copy modeled bytes, and lookup,
preparation, allowance and EVM driver answers are synthetic. Cases such as
an inverted interval test arithmetic only. Static interpretation checks
selected paths through decisions, including 0x2a05ac0. It does not execute
contracts, infer that every script is reachable from JSON, prove parameter
decoding, scheduling or permit behavior, or validate the final wire envelope.
The baseline handler at `src/evm-rpc/src/handlers.rs` uses overrides or a
fixed transfer/create fallback. The Rust probe is independent of that path.

The checker rejects six changed instruction bytes through changed probe
sequences or replies, a swapped task slot, a redirected preparation edge
and a Rust mutant excluding exact ratio equality. A first cap control failed
to distinguish 30,000,001 because the prepared transaction independently
limited gas to 30,000,000. The checker retains that negative case and also
raises the prepared limit to isolate the changed bound.

The two Linux objects agree with each other. No target machine-code match
is claimed, no normalization is used and no new windows are registered.
Remaining work includes actual #3918 execution, the shared helper body,
complete error variants, task transport, data, vtables, relocations, unwinding
and independent full-scope review. Next compare the actual driver result
layout and its gas words to these fixtures before integrating the search.
