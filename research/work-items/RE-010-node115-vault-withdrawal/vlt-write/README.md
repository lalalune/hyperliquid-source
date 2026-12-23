# RE-010 #3925 • Writing Locus.vlt from both state layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component ABCI. Base 6061ffc21d0130ab6d19dd4ffef4dbf2262097d4.

## Evidence

Change types: non-ui
Proof of change: The prior writer could emit one Vault. encode_checkpoint_vaults now writes the complete collection value for the named checkpoint callback, preserving each independent outer address.
Test results: Ten collections, 170 records per state layout, exact agreement on both field outputs, successful native readback and identical second emission. Both Cargo profiles pass 58 focused tests. Reversing the collection or using the inner address fails the byte comparison.
Runtime logs: fields.tsv stores raw outputs, native.log stores FDE hashes and negative controls, offline.log records the environment, source hashes, unmasked instructions and Cargo results.

### Observations

The [snapshot wrapper](../vault-write/) sets 00 04 00 01 00 at
0x4e4b8c1 and 0x4e4b8c9 before calling 0x5480950. The named probe
uses these options on both paths. Each starts at the effective address
load with R14 pointing to a borrowed serializer and R15 to synthetic
state. The [reader](../locus-vlt/) at 0x1972980 consumes the complete
input. We copy its 32-byte collection header without replacing the
rows. The compact path loads +0xa18 at 0x5480cc3, the expanded path
+0x1588 at 0x5481c73. We stop at 0x5480cd5 or 0x5481c85 on return
from 0x5673e00. Both pass through 0x52d78b0 and enter the borrowed
Vault writer at 0x4d7ee30 once per row.

In fields.tsv, input selects MessagePack map or pair-array framing.
Each records entry gives a decimal outer address followed by the
one-based row of [values.tsv](../vault-write/values.tsv). The input
address is binary, 20 bytes big-endian. Shape distinguishes deque
from tree. Field includes a3 76 6c 74, the vlt key, then a sorted
array of pairs with lowercase hexadecimal addresses. There are no
byte masks. Cases include empty input, 15/16 and 64/65 entries,
parents, a 65-follower Vault and keys that differ from vault_user.
Both outputs agree. We reread the normalized value and emit again
through the compact path. In Rust, encode_named_checkpoint supplies
the key and unrelated fields use zero placeholders.

### Limits and controls

Static interpretation inherits the allocator and library models from
the prior writer. Only the selected field runs. No whole-state restore
or allocation-failure claim. Shifting each displacement by 32 selects
an empty neighbor and changes a 369-byte field to a3766c7490. Forcing
mode +0xb to zero on a normal Vault omits the key and reproduces the
length-one relationship refusal. The snapshot options select named mode.

## Reproduce

From the repository root with cached crates and the pinned ELF.

~~~bash
d=research/work-items/RE-010-node115-vault-withdrawal/vlt-write
r=work/reviews01/vltwrite
mkdir -p "$r"
python3 -B "$d/outer_write.py" >"$r/confirm.tsv" 2>"$r/confirm.log"
cmp "$d/fields.tsv" "$r/confirm.tsv"
cmp "$d/native.log" "$r/confirm.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
a=(--manifest-path src/node115-abci/Cargo.toml --target-dir work/reviews01/vaultwire/target --offline --locked)
for profile in dev release; do
    cargo test "${a[@]}" --profile "$profile" --test vault_writer --test vault_relationship --test vault_policy --test state_records --test follower_balances --test locus_vaults --test state_vaults --test vault_lockups --test state_file --test state_file_forms --test state_trackers --test state_maps --test named_checkpoint --test state_guards --test state_scalars
    cargo test "${a[@]}" --profile "$profile" --lib state::state_vaults::write::tests
done
cargo clippy "${a[@]}" --test locus_vaults --no-deps
~~~

The new test alone on base fails E0432. In encode_checkpoint_vaults,
independently substitute &vault.vault_user for key in writer.user
or iterate vaults.iter().rev(). Each dev run of
`cargo test "${a[@]}" --test locus_vaults` fails the new comparison.
Clippy reports ten existing warnings outside the changes.
