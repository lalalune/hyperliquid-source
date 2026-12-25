# RE-010 #3925 • The relationship field in a persisted Vault

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component ABCI. Base 083de4fe53b19f75759543620f3c64f5649f751e.

## Evidence

Change types: non-ui
Proof of change: The base accepted normal/short, an array containing only a variant name. The reader now rejects this input, preserves all three relationship types and reads child sets. Using the direct address reader when data precedes type fails children/bytes/1.
Test results: All 102 Vault outcomes agree, including 68 refusals. Four interpreted mutations changed results. Fifty-two focused tests passed per profile. Linking the two existing crates still matched 800 follower balances, 848 queries and six duplicate refusals in debug and release.
Runtime logs: values.tsv contains complete synthetic records, tags, ordered children and refusal strings or codes. native.log records hashes and controls. offline.log contains versions, calls, failures and test outputs.

### Observations

The map call at 0x1aed3fa and the sequence call at 0x1aef251 both
reach 0x1994cc0. The relationship has type and data fields. Type is
required. In a map, normal and child accept absent or nil data. Parent
requires data. Arrays require both elements even for unit variants.
Repeated type or data fails. Unrelated keys are ignored.

The exact matcher at 0x28675e0 returns normal = 0, child = 1 and
parent = 2. The same numbers are visible at the beginning of the
184-byte Vault. Each text-tag control independently changes one
matcher return. Unsigned indices and one-entry maps to nil are also
accepted for type. The implementation shares this identifier handling
with [Vault.s](../vault-policy/). The two fields have distinct names
and discriminants.

In the direct parent arm 0x2862c59 calls 0x1ba0b10. The only required
data key is childAddresses. The call at 0x1ba109f reaches 0x19d5520.
Its address parser at 0x1a03ff0 consumes individual users and the set
comparison at 0x19d599b compares all 20 bytes. Replacing the length
with 16 drops one of two keys that differ in the last byte. Duplicate
addresses collapse. The returned root, height and count are at +8,
+16 and +24. The probe reads keys at node +8, count at +0xe6 and
edges at +0xe8. Fourteen descending keys exercise an internal node.

When data comes first, the path through 0x2862e56 and 0x1fc9c30
uses buffered content. It rejects an empty bin for childAddresses and
an array of twenty integers for one address. Both are accepted when
type comes first. Bin addresses of length twenty and hexadecimal strings
work in either order. Rust delays the interpretation of that slice
until the tag is available and distinguishes these forms.

### Limits

All thirteen named fields now have typed readers. This is a bounded
readback of selected records. Unusual nested encodings and all possible
error precedence combinations remain unchecked. The Rust test compares
error categories and relevant values, omitting expected-type suffixes.
Some strings come from native error formatting and some are reader
codes as described in the earlier packets. Allocation and formatting
models are inherited from vault-policy with overlapping copies through
memmove at 0x64df568. Static instruction interpretation only. No linked
identity, whole-state validation, live restore or gate change.

## Reproduce

From the repository root with cached crates and authenticated ELF.

~~~bash
d=research/work-items/RE-010-node115-vault-withdrawal/vault-relationship
r=work/reviews01/vaultrelationship
mkdir -p "$r"
python3 -B "$d/relationship.py" >"$r/confirm.tsv" 2>"$r/confirm.log"
cmp "$r/confirm.tsv" "$d/values.tsv"
cmp "$r/confirm.log" "$d/native.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
a=(--manifest-path src/node115-abci/Cargo.toml --target-dir work/reviews01/vaultwire/target --offline --locked)
for profile in dev release; do
    cargo test "${a[@]}" --profile "$profile" --test vault_relationship --test vault_policy --test state_records --test follower_balances --test locus_vaults --test state_vaults --test vault_lockups --test state_file --test state_file_forms --test state_trackers --test state_maps --test named_checkpoint --test state_guards --test state_scalars
done
cargo clippy "${a[@]}" --test vault_relationship --no-deps
~~~

For the two-crate test follow [follower-map](../follower-map/#reproduce).
Cargo paths are omitted. Clippy reported ten existing library warnings.
The initial base had a memtable replay pin mismatch resolved upstream.
The two base versions of the reader are identical. On the base run only
the new refusal test. For the control change the pending value call to
`Self::data(&mut value, index, false)`. Both dev runs of
`cargo test "${a[@]}" --test vault_relationship` exit 101.
