# RE-008 #3926 consensus certificate selection for vote headers

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 4b5cf70b45d816c037f12897dc2823eba8bea020. Independent MIT Rust.

## Reproduce

From repository root with versions in trace.log and after.log.

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc/vote-certificate-rounds
python3 "$p/trace.py" | diff - "$p/trace.log"
cargo test --manifest-path src/node115-consensus/Cargo.toml --offline --locked
make verify
make catalogue-check
```

before.log retains compiler errors from adding --test vote_certificate with
the new fixture on the base. after.log retains test stdout and tails of the
two shared checks on the refreshed base. Existing vendor warnings omitted.

## Evidence

Change types: non-ui
Test results: 51 passed, 21/21 single-bit instruction mutations detected.
Both shared checks passed on the refreshed base including vote-stake-history.
Proof of change: the base required manually populated vote fields.
The new PendingBlockHeader::from_block resolves both certificate choices
and drives try_vote with real StakeHistory and a recording assertion on
leader arguments. For QC words (2011,2010,100) admission uses 100 and
the vote uses 2010, selecting snapshot 1810. A wrong fallback misses it.
Runtime logs: before.log, after.log, trace.log. Static target analysis only.

## Implementation and comparison

trace.py records raw x86-64 VA ranges, FDE hashes and slot relocations.
At 0x2e07dc6 the QC sentinel selects block+20 hex. Otherwise extra QC
at +a8 wins over TC high QC at +18 when present. The parent link comes
from the selected certificate at +48 through +67. The same selection at
0x59608b0 uses a separate base round (+50 for QC, +a0 for TC), increments
with saturation and stores the block round at output+30. The certificate
word +38 wins when its saturating successor equals +30, else +40 wins.
This differs from the unconditional +40 used at 0x59d6c12.

The vote constructor writes this lookup at rsp+440+40. The stake call
reads rsp+480. The wrapper at 0x2786530 copies this lane to rsp+4a0+40,
read as RCX at 0x2e084f4 beside the independently saturated routing round.
Tests separate TC routing from the extra QC, include both saturation and
wrap counterexamples, and preserve the admission lookup.

## Limits

Logical fields only. Caller supplies block hash and timestamp. No native
execution, signature or digest closure, byte comparison, masks, registration
or progress gate. Next check candidate ordering for competing blocks at
the same round in the initial search before 0x2e07d1c.
