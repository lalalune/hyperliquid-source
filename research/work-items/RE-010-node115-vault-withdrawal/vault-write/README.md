# RE-010 #3925 • Paired Vault writers and relationship readback

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component ABCI. Base c5310a1e5938b464acbfeb735cbd0e1e27463fd8.

## Evidence

Change types: non-ui
Proof of change: The previous implementation could append lockup_duration alone. encode_vault now emits all 13 fields. The new byte comparison rejects writing an extra nil to make the positional normal relationship readable.
Test results: On twenty Vault inputs the two #115 writers agree on all forty named and positional outputs. All twenty named outputs round trip. The original positional outputs reach eighteen length refusals and two type refusals. Both Rust profiles pass 57 focused tests. Four byte mutations change output.
Runtime logs: values.tsv records raw input, named output, positional output and its native readback error. native.log has target and FDE hashes, call bindings, boundary probes and controls. offline.log has versions, selected instructions, base and control failures and final Cargo output.

### Observations

The [owned writer](../../RE-010-i3925-vaults-vec-time/) at 0x28b9990
reads the mode byte at +0x1b of an inline Vec serializer. The
[borrowed writer](../../RE-010-i3925-vaults-borrowed-parents/) at
0x4d7ee30 checks +0x0b after a pointer to the Vec. Both receive
the actual 184-byte output of [0x1aec430](../vault-relationship/).
Each appends to an existing three-byte prefix with room to spare.
Only the appended bytes appear in the table. There are no byte masks.

The snapshot wrapper sets the options at 0x4e4b8c1 and 0x4e4b8c9
to 00 04 00 01 00 and calls 0x5480950 at 0x4e4b8de. The mode byte
is 1 there. The vlt call sites 0x5480cd0 and 0x5481c80 both target
0x5673e00. Its call at 0x5673f16 reaches 0x52d78b0 and the borrowed
Vault site at 0x52d7c6a. These are static bindings. The direct writer
probe also sets the mode byte to 0 independently. No selected snapshot
caller is shown to use that option.

In named mode the relationship is a type map, with data for parents.
With positional records, normal and child become one-item arrays.
The reader rejects them at length 1. A parent emits two items, but
the second is an array of one set. The reader expects a map there.
The Rust reader and writer preserve this asymmetry. Each normalized
named output is stable on another native read and write.

Follower entries use arrays of sorted [key, value] pairs even in named
mode. The cases include a 65-entry tree, 15 and 16 entries, integer
width changes and both signed extrema, binary64 payloads, negative
zero, duplicate child addresses, an extended year, a leap second and
fractional seconds. The two additional long names in native.log are
65535 and 65536 copies of ASCII z on the normal record. Their length
prefixes and complete-output SHA-256 values are recorded separately.
The probe for 0x57ceba0 checks only the array header for large counts.

### Limits

Static instruction interpretation reuses the previous library models
with a larger bounded heap. No formatter, clock, amount, address,
relationship or follower writer is replaced. The Rust length overflow
and invalid clock errors guard manually supplied inputs. No allocator
failure or whole-state restore claim. The next boundary is the outer
vlt field, including the independent keys for individual Vault records.

## Reproduce

From the repository root with cached crates and pinned ELF.

~~~bash
d=research/work-items/RE-010-node115-vault-withdrawal/vault-write
r=work/reviews01/vaultwrite
mkdir -p "$r"
python3 -B "$d/writeback.py" >"$r/confirm.tsv" 2>"$r/confirm.log"
cmp "$d/values.tsv" "$r/confirm.tsv"
cmp "$d/native.log" "$r/confirm.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
a=(--manifest-path src/node115-abci/Cargo.toml --target-dir work/reviews01/vaultwire/target --offline --locked)
for profile in dev release; do
    cargo test "${a[@]}" --profile "$profile" --test vault_writer --test vault_relationship --test vault_policy --test state_records --test follower_balances --test locus_vaults --test state_vaults --test vault_lockups --test state_file --test state_file_forms --test state_trackers --test state_maps --test named_checkpoint --test state_guards --test state_scalars
    cargo test "${a[@]}" --profile "$profile" --lib state::state_vaults::write::tests
done
cargo clippy "${a[@]}" --test vault_writer --no-deps
~~~

For the Rust control, emit 92 a6 6e 6f 72 6d 61 6c c0 for a positional
Normal. The dev run of `cargo test "${a[@]}" --test vault_writer` exits
101. Cargo paths are omitted. Clippy reported ten existing warnings
outside the changes.
