# RE-010 #3925 • Vault policy bytes, commission and text

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component ABCI. Base bf132267d3e58bbecf5c2dbb670ebeddd2eb7ba2.

## Evidence

Change types: non-ui
Proof of change: The base skipped these seven fields and accepted an invalid UTF-8 name (name:a1ff). The reader now exposes them, checks their types and retains the observed defaults. Substituting false for the default of allow_deposits fails the named-record test.
Test results: 187 complete inputs, 76 accepted and 111 refused, agree with the reconstructed fields and error categories. Fifty focused offline Cargo tests pass per profile. Four single-byte changes alter the interpreted outputs.
Runtime logs: values.tsv includes every synthetic Vault encoding and readback. native.log records the FDE hashes and control outputs. offline.log includes versions, calls and test results.

### Observations

In 0x1aec430, the name and description calls at 0x1aece92 and
0x1aed243 reach 0x1b8ddb0. The returned text pointers and lengths
are at +0x28/+0x30 and +0x40/+0x48. Both UTF-8 str and bin strings
work. Invalid UTF-8 returns tag 7 for str or an invalid-value error
for bin. The commission at +0x70 retains negative values, infinity,
negative zero and a NaN payload. Both arms reach 0x3423120.

| Field | Offset | Named call | Positional call | Missing from map |
| --- | --- | --- | --- | --- |
| is_closed | +0xb4 | 0x1aed1e7 | 0x1aef174 | required |
| allow_deposits | +0xb5 | 0x1aed0ba | 0x1aef1f6 | true |
| always_close_on_withdraw | +0xb6 | 0x1aecf9a | 0x1aef891 | false |
| s | +0xb7 | 0x1aed075 | 0x1aef8c4 | D |

The first three require boolean markers. The fourth reaches 0x17b4db0.
At 0x2865780 the identifier compares one-byte names with 0x44 and
0x55. D maps to 0, U to 1. Unsigned indices 0 and 1 work, including
a unit variant encoded as a one-entry map to nil. Signed indices fail.
The [older schema probe](../../RE-008-alt-vault-oracle-meta/harness/l/src/trackers.rs)
used enabled and blocked. Both spellings fail in this reader. Their
possible relationship to the D and U tags remains open. Neither tag
changes the relationship field at index 10.

The final result column for valid rows is name hex, description hex,
the binary64 commission word, then the four policy bytes in address
order. All 16 flag combinations are checked in both input forms.
For rejected inputs tests compare field names or refusal categories.
Invalid str UTF-8 is compared by tag and unknown variants by category.
The [follower probe](../follower-balances/) supplies the allocation and
error models. For longer error strings the growth call at 0x141e106
uses a bounded copy from the old RDI allocation to a new buffer of
RSI bytes. No field reader is replaced.

Only synthetic inputs and static interpretation. The relationship
payload is still opaque in this increment. The policy bytes do not
establish the full business rules, compiled identity or a restore gate.

## Reproduce

From the repository root with the pinned ELF and cached crates.
Build paths are omitted. Clippy returned success with ten existing
warnings outside this change.

~~~bash
d=research/work-items/RE-010-node115-vault-withdrawal/vault-policy
r=work/reviews01/vaultpolicy
mkdir -p "$r"
python3 -B "$d/policy.py" >"$r/confirm.tsv" 2>"$r/confirm.log"
cmp "$r/confirm.tsv" "$d/values.tsv"
cmp "$r/confirm.log" "$d/native.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
a=(--manifest-path src/node115-abci/Cargo.toml --target-dir work/reviews01/vaultwire/target --offline --locked)
for profile in dev release; do
    cargo test "${a[@]}" --profile "$profile" --test vault_policy --test state_records --test follower_balances --test locus_vaults --test state_vaults --test vault_lockups --test state_file --test state_file_forms --test state_trackers --test state_maps --test named_checkpoint --test state_guards --test state_scalars
done
cargo clippy "${a[@]}" --test vault_policy --no-deps
~~~

For the base run keep just the refusal test. For the negative control
change the default of allow_deposits to false in state_vaults.rs.
Both dev runs of `cargo test "${a[@]}" --test vault_policy` exit 101.
