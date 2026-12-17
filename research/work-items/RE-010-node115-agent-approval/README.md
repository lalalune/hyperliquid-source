# RE-010 · ApproveAgent3 from admission to account writes

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `action-dispatch`, central arm 1. Which identity, expiry, limits
and displaced keys survive a normal return, including an error return?

[Account logic](../../../src/action-dispatch/src/agent.rs) runs from
[Admission::handle](../../../src/action-dispatch/src/selection.rs). The
[account indexes](../../../src/action-dispatch/src/accounts.rs) include
the owner-to-name list and follow-ups from the earlier
[first-match erase](../RE-001-node115-agent-erase-source/README.md).
[Subaccount volume](../../../src/action-dispatch/src/sub_accounts.rs)
is shared with arm 6. The [tests](../../../src/action-dispatch/tests/handler_admission/agent.rs)
read both trace sets. All addresses are linked VAs.

## Decisions observed in the target

* 0x2bdad05..0x2bdad15 passes action +8. The wrapper at 0x2c05c70
  resolves the caller, checks both prior keys and sends the effective key
  to two shared checks. It passes the original key to 0x2cf0c40. The agent
  occupies action +0x48..+0x5c. An absent name has first word 1 << 63,
  bypassing the length load. A present length above 100 bytes returns 0x158.
* Missing and empty names take two successive additions of 604800 seconds.
  A plain nonempty name keeps its bytes and gets 7776000 seconds. The
  clock comes from exchange +0x60. These additions saturate at the
  calendar maximum. Inputs use ordinary Gregorian times with CE days,
  seconds and nanoseconds, excluding leap-second representations.
* 0x44b7020 checks a final `valid_forever` after stripping trailing
  whitespace. It requires a whitespace boundary or start of input and
  returns the trimmed prefix with no deadline, even if the prefix
  contains another marker. Any remaining use of this marker fails with
  0x57. The other delimiter, `valid_until`, can directly adjoin the name
  and digits. The trimmed right side must be an unsigned decimal u64.
  A leading plus is valid. Repeated delimiters and overflow fail with
  0x57. The millisecond conversion at 0x3d4f490 accepts the last date
  through 8210266876799999 ms. A later date returns 0x89 on the modeled
  normal error path. Empty trimmed prefixes select the primary operation.
* 0x2c75620 first rejects a nonzero agent with a DEX or spot account
  (0x55), including zero-volume rows. It then checks finite deadlines
  against the closed interval from now +6 seconds to now +15552000
  seconds (0x58). The owner's pending-removal entry at +0x3c10 comes
  next (0x173). Removals still pass through both time comparisons.
* Only the named, nonzero case calls 0x46f3fc0. Each chain set has four
  addresses. A hit supplies 10 even if volume would give more. Otherwise
  0x29dfea0 and 0x294bcd0 sum the first return lane of 0x2a8ae60 for
  owner and children with saturation. Below 10000000 the bonus is zero.
  Starting at that threshold it is 10 + min(70, floor(total / 10^10)).
  The volume records and any live account writes refer to the same DEX
  and spot indexes. Classification at +0x968 is a separate lookup.

| Operation | Checks and effects |
| --- | --- |
| Primary, 0x3be8990 | Zero clears the current entry, including a successful no-op on miss. A key already in the reverse index requires a matching owner and the same current primary (0x54). That case renews without queuing removal. A fresh key updates both maps and displaces any prior primary. |
| Named, 0x3be7200 | Reject lengths outside 1..=16 bytes (0x56), then any reverse hit (0x59). Replace the first exact name in place or append. Only an append checks 3 + twice the bonus. The three owner constants at 0x7c936d..0x7c93a9 bypass this check. They match entries 16..19 of the existing nonce address table. Failure 0x5a carries the cap at +8. |
| Named with zero key, 0x3be79a0 | Create the list even on a miss (0x5c), remove only the first exact match and preserve order. |

All three displacement paths construct a singleton with 0x3900d60 and
write it through 0x3eca790 at agent state +0x120, the same +0x3c10
index checked before admission to the writers. It contains the previous
20-byte key and a saturated time six seconds after the exchange clock.
The old reverse entry stays in place. A second approval now sees 0x173.
The new named-row deadline occupies the twelve bytes formerly opaque
to the erase helper. For a zero date the two inactive time words are
ignored. On success 0x23703e0 collects open vaults of the original owner.
0x2c76270..0x2c7630b drops their copied names and temporary vector and
returns success. No vault change was observed or implemented.

## Validation boundaries

The verifier authenticates the ELF, binds direct calls, relocations,
literal data and imported names, and uses the repository instruction
interpreter on synthetic memory. It starts at 0x2c05c70. The first
matrix stops at each writer entry or captures an earlier return. The
second follows the writers to the outer return and records the result,
primary, ordered names, sorted reverse index and pending row. It uses
the target hash routine to seed index buckets and checks lengths after
writes. Cases include actual key hits in all three initialized chain
sets, subaccount overflow, nanosecond neighbors, 100/101-byte strings,
Unicode whitespace, the 163-entry limit, simultaneous failures, repeated
names, absent-owner erasure, a wrapping vault ring and maximum dates.
The initial Rust fixture for clearing an existing primary mistakenly
seeded its reverse entry with the incoming zero address. Correcting the
fixture to keep the original nonzero key resolved that mismatch.

Alias resolution and shared checks use controlled returns in the
interpreter. Rust tests exercise the admission implementation separately.
The verifier supplies initialized lazy data, detached allocation, copies,
comparisons, normal overflow-hook return and the 0x1567a50 error result.
It skips deallocation effects. The maps have spare capacity and the
vault collector uses zero or one matching row. The Rust model assumes
consistent account snapshots. Local chain lookup reports InvalidChain
where the native path panics. Invalid detached references and UTF-8
are Rust input errors. Allocation failure, unwind behavior, error
formatting, later queue draining, signing, nested routing and whole
component byte identity remain open. No compilation masks or additional
matched-window credit arise from this semantic result.

## Evidence

Change types: non-ui

Test results: Linux x86-64 worktree based on `043140db1f03cf49f10d462436a5f385ad28abb3`, rustc 1.95.0, Python 3.14.10, Capstone 5.0.7. Strict Clippy passed. Debug and release each passed 233 dispatch tests. The 12 vault tests and seven dispatch closure and caller tests passed.

Proof of change: The previously borrowed arm now completes its own state writes. [Instruction anchors](records.json) cover 57 FDEs and 35 rejected mutations. [Preparation cases](cases.jsonl) cover 407 inputs. [Writer cases](writes.jsonl) cover 78 successes and 89 failures. [Input hashes](inputs.sha256) and the [verifier](verify.py) pin the comparison.

Runtime logs: [Offline results](offline.log) include commands, tools, 1,067,066 interpreter steps including map setup, 4,771 visited instructions, test names and results. Dependency warnings are omitted. No captured executable was launched.

## Replay

```sh
e=research/work-items/RE-010-node115-agent-approval
sha256sum -c "$e/inputs.sha256"
python3 -B "$e/verify.py"
python3 -B -m unittest -v tests.test_action_dispatch_closure_115 tests.test_action_dispatch_callsite_graph_115
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --manifest-path src/vaults/Cargo.toml
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
