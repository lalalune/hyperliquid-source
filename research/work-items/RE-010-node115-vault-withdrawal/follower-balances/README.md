# RE-010 #3925 • Persisted follower balances

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component ABCI. Base c6bc81c9bb602ca6283437b4cc7e655d55d01832.

## Evidence

Change types: non-ui
Proof of change: The [vault projection](../vault-rows/) skipped ownership and net ledger change. The base accepted a nil fraction, case f:c0. The reader now rejects that value and retains all three numeric words for valid rows. An unchecked signed conversion still fails case n:cf8000000000000000.
Test results: 86 accepted and 54 refused records agree with #115 on values or refusal category. All 43 focused tests pass in both dev and release. Three single-byte mutations change native results.
Runtime logs: values.tsv contains all synthetic Vault inputs and the direct readbacks. native.log records the target, FDE hashes, relocations and negative controls. offline.log retains versions, instructions, test results and control failures.

### Observations

The call chain starts at the Vault reader 0x1aec430, through 0x195d050
to each 48-byte value at 0x1949fc0. In a one-element map the value
follows the key and padding at +24 in a 72-byte row. Interpret the
three 64-bit words before the first clock as follows.

| Offset in value | Short and long names | Map and sequence calls | Value |
| --- | --- | --- | --- |
| +0 | o.f, ownership.fraction | 0x1c47918, 0x1c48019 | binary64 bits through 0x3423120 |
| +8 | o.b, ownership.basis | 0x1c47217, 0x1c48055 | Ntl via 0x17d4770 |
| +16 | n, net_ledger_change | 0x194a2e9, 0x194a85f | Ntli via 0x17cb550 |

0x194a204 and 0x194a810 call the ownership reader at 0x1c46fa0.
Missing or repeated names fail with the short key, even for an alias
followed by the short name. Negative, infinite and NaN fractions
survive. Replacing either stack displacement at 0x194a21b or 0x194a228
with the other makes the fraction and basis words coincide.

The basis accepts all u64 values. The net change accepts i64::MIN
through i64::MAX. Bare unsigned overflow takes the sign branch at
0x33f77dc to the NtliPriv error at 0x41fcff0. Inverting the branch
turns 2^63 into i64::MIN. An array takes the i64 visitor at 0x3433aa0
and rejects that same number via the invalid-value template 0x446a6b.
Both amount fields accept a one-element array or skip an arbitrary
second value. A third triggers length mismatch after two.

### Implementation and limits

The Rust reader uses existing Float, UsdcNtl and record logic. Ntli
shares the array handling of Sz and Px. Distinct signed overflow and
array errors are retained. The regression compares exact accepted
words and decoded errors. Rust error codes omit the expected-type
suffix. The test renders field names and known empty-array errors for
comparison with target strings.

Static interpretation only. The [prior model](../lockup-wire/) of
library calls and the bounded allocator from [vault-rows](../vault-rows/)
remain. For 0x3046740 the two format templates use the existing scalar
codes. Other tag-6 strings are read from the interpreted output. No
normalization of numeric bits. No claim for all invalid encodings,
unrelated Vault fields, compiled equality or live restore. Next check
the values and clocks together in multi-follower maps.

## Reproduce

Run from the repository root with the authenticated ELF and cached
crates. The log omits Cargo build paths. Clippy returned success with
ten existing warnings outside the changes.

~~~bash
d=research/work-items/RE-010-node115-vault-withdrawal/follower-balances
r=work/reviews01/vaultbal
mkdir -p "$r"
python3 -B "$d/balances.py" >"$r/confirm.tsv" 2>"$r/confirm.log"
cmp "$r/confirm.tsv" "$d/values.tsv"
cmp "$r/confirm.log" "$d/native.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
a=(--manifest-path src/node115-abci/Cargo.toml --target-dir work/reviews01/vaultwire/target --offline --locked)
for profile in dev release; do
    cargo test "${a[@]}" --profile "$profile" --test follower_balances --test locus_vaults --test state_vaults --test vault_lockups --test state_file --test state_file_forms --test state_trackers --test state_maps --test named_checkpoint --test state_guards --test state_scalars
done
cargo clippy "${a[@]}" --test follower_balances --no-deps
~~~

On the base, run only the refusal test with the new NtliOverflow match
arm omitted. For the negative control replace the bare unsigned arm in
Ntli::read with `Token::Unsigned(v) => Ok(Self(v as i64))`.
Both dev runs of `cargo test "${a[@]}" --test follower_balances` exit 101.
