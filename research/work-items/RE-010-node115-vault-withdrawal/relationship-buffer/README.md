# RE-010 #3925 • Buffered addresses and payloads of VaultRelationship

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component ABCI. Base 7cef5c6c7ebc5cd46dd972d2108a1fe535ef5a50.

## Evidence

Change types: non-ui
Proof of change: Base Rust returns utf8:0:1 for a1 ff in a child address when data precedes type. Target returns invalid length 1. Other buffered positions report an unexpected byte array. A buffered extension in the address slot is a sequence.
Test results: 88 complete Vault reads, 12 accepted and 76 refused, reproduced in Rust with the prior 102 records. Three one-byte mutations alter the buffered outcome and preserve the corresponding direct outcome. Sixty focused tests pass per profile.
Runtime logs: values.tsv stores full inputs and target results. native.log includes target/FDE hashes and mutation outputs. offline.log records versions, selected instructions, pre-fix and control failures and final tests.

### Target observations

Both Vault layouts reach [0x1994cc0](../vault-relationship/).
When data precedes type, 0x2862962 calls 0x17fb290 to buffer content.
The call through 0x64dfca8 at 0x17fb800 resolves to 0x16815e0. The
UTF-8 result selects content tag 13 or 15 at 0x17fb80e. Making the
immediate 15 turns a string of twenty ASCII zeroes into the address
30 repeated twenty times. Normally this text needs forty hex digits.
An invalid UTF-8 string of length twenty is already a raw address.
Mixed text and binary copies of the same address collapse to one key.

Buffered parent data takes 0x2862e56 → 0x1fc9c30 → 0x1fec5f0.
The address call at 0x1fec75b reaches 0x2125310. For tag 0x13
(extension) the reader unwraps one level before calling 0x1feed00
at 0x212537b. The result is an unexpected sequence even with a
negative extension type. Changing the tag test exposes a newtype
struct. The ordinary address call at 0x212540d supplies length 20.
Changing this to 19 rejects a previously accepted 20-byte address.

With type first, the call at 0x2862c59 leads to 0x1a03ff0.
For malformed text the raw attempt at 0x1a04544 can succeed. On
failure 0x1a0467f stores error tag 7. The final Vault result holds
that tag at +8, valid prefix length at +16 and optional error length
at +24/+25. For buffered input the byte length error survives.

### Limits

Static x86 interpretation inherits the prior library and allocator
models. No replacement of the UTF-8, address or relationship readers.
Rust compares error kinds and values without the expected-type suffix.
Complete field inputs only. Truncated containers, all error precedence
combinations, a full state restore and compiled identity remain open.

## Reproduce

Run from the repository root with the pinned ELF and cached crates.

~~~bash
d=research/work-items/RE-010-node115-vault-withdrawal/relationship-buffer
r=work/reviews01/vaultbuffer
mkdir -p "$r"
python3 -B "$d/buffered.py" >"$r/confirm.tsv" 2>"$r/confirm.log"
cmp "$d/values.tsv" "$r/confirm.tsv"
cmp "$d/native.log" "$r/confirm.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
a=(--manifest-path src/node115-abci/Cargo.toml --target-dir work/reviews01/vaultwire/target --offline --locked)
for profile in dev release; do
    cargo test "${a[@]}" --profile "$profile" --test vault_writer --test vault_relationship --test vault_policy --test state_records --test follower_balances --test locus_vaults --test state_vaults --test vault_lockups --test state_file --test state_file_forms --test state_trackers --test state_maps --test named_checkpoint --test state_guards --test state_scalars --test state_multi_sig_tracker
    cargo test "${a[@]}" --profile "$profile" --lib state::state_vaults::write::tests
done
cargo clippy "${a[@]}" --test vault_relationship --test state_records --no-deps
~~~

Run `cargo test "${a[@]}" --test vault_relationship` in dev with only
the new tests on base. Then independently remove Token::Ext from the
buffered address arm, remove the buffered condition in refuse_payload,
or force that condition false. Each fails a different comparison.
Cargo paths are omitted. Clippy reports ten existing warnings.
