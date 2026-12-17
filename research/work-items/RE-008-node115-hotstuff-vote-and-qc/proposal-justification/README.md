# RE-008 #3926 consensus proposal justification after selection

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust in `src/node115-consensus/src/voting.rs`. The question is
which certificate survives into the unsigned block and when state loses its TC.
The revision in each test log identifies the unmodified source base.

## Evidence

Change types: non-ui

Proof of change: The previous pipeline ended at the batch watermark. In the
existing synthetic timeout fixture, a retained round-400 QC and a round-500 TC
carrying a round-250 QC reach round 501 with just batch 11. The original
pipeline still holds the TC there. Continuing selection now yields that TC,
the complete local QC as extra, and batch 11. The local TC slot is empty.
Guard rejection and missing ancestry preserve the original TC.

Test results: The assertion alone failed on the base (exit 101). The connected
fixture passed, as did all 19 tests across the four targets below. Nine table
rows cover direct priority, strict comparison, both saturation points, absent
and mismatched TC rounds, and selected empty batches. A nonzero final hash byte
with no parent tests the late exit in isolation. All 23 one-bit changes to
instruction copies were detected, including reversed branch conditions.

Runtime logs: before.log and after.log retain offline test stdout with commands,
versions, base and digest. Cargo stderr included vendored unexpected cfg
warnings. trace.log records ELF virtual addresses, FDE hashes, selected bytes,
and mutation results. No captured executable ran.

## Observations and interpretation

The call at 0x2e11a27 reaches 0x2e13ea0. The stack saves state+0x838 at
+0x50, its absent sentinel (2^63 + 1) at +0x48 and state+0x720 at +0x88.
After writing +0xaf0 at 0x2e14c28, the zero hash at +0x768 selects the epoch
at 0x616c04. Otherwise a miss in either pending map representation exits to
0x2e15240. A present header supplies a packed time at +0x110.

At 0x2e14dda the increment and conditional move compute the saturating
successor of +0x750. Equality with +0xae0 takes the QC copy at 0x2e14e11
and writes the absent TC sentinel to the first justification word. Otherwise
0x2e14f5d requires a present TC and the same successor test on +0x8c0.
Failure exits without undoing the watermark. The 0x90-byte TC copy precedes
an optional 0x68-byte QC. Unsigned jbe at 0x2e14fb1 skips the extra copy
when +0x750 is at most +0x868, leaving the saved sentinel. Both successes
store the sentinel at state+0x838 at 0x2e14eae before block handoff.

These offsets agree with the QC and TC records in proposal-qc-refresh and
proposal-prefix-watermark. The Rust continuation moves the retained TC into
the block instead of modeling native clone and drop. It requires one coherent
state across guards and selection, a full QC, valid parent dates and valid
maps. The missing-parent control forces a branch that normal ancestry may
already prevent. No claim about malformed dates, helper closure, byte identity,
masks, relocation coverage or gates. Next resolve the timestamp comparison
at 0x2e14dba. Signing and enqueueing remain outside this projection.

## Reproduce

From the repository root with the logged stable Rust toolchain, Python 3.12.3,
Capstone 4.0.2 and GNU binutils 2.42, using the existing Cargo.lock and
default test profile. For the negative run only, on the logged base replace
the final assertion in timeout_to_proposal_uses_retained_qc_and_reports_deeper_missing_hash
in tests/timeout_ingress.rs with the following and run the filtered test.

```rust
        if result.is_some() {
            assert!(r.last_tc.is_none(), "constructed proposal must consume the retained TC");
        } else {
            assert_eq!(r.last_tc.unwrap().high_qc.hash, [0; 32]);
        }
```

On the patched tree run

```sh
d=research/work-items/RE-008-node115-hotstuff-vote-and-qc/proposal-justification
s=src/node115-consensus
{ python3 "$d/trace.py" && objdump -s --start-address=0x616c04 --stop-address=0x616c10 artifacts/node/115/hl-node | sed 's/ *$//'; } | diff - "$d/trace.log"
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --test timeout_ingress timeout_to_proposal --quiet
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --test timeout_ingress --test highest_qc --test vote_certificate --test advance_round_vectors
```
