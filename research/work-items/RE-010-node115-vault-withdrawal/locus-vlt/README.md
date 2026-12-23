# RE-010 #3925 • Persisted Vault map in Locus.vlt

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component ABCI, reference f6fb368c987fe2aa512024761558cab777ccf4b0.
This connects the [individual timing projection](../vault-rows/) to
the framed MessagePack state file.

## Evidence

Change types: non-ui
Proof of change: Both encodings retain the outer address separately from Vault.vault_user. Rebuilding the collection with that inner key loses rows and fails the test. Four one-byte controls change the interpreted results.
Test results: All 30 interpreted cases and 614 attempted Vault reads agree with the Rust projection on key order, selected values and refusal order. All 33 focused Cargo tests passed in dev and release.
Runtime logs: native.log records ELF FDE hashes and controls. offline.log retains versions, selected direct calls, prior failure, wrong-key control and test results. cases.tsv identifies every input and result.

### Observations

At ELF VA 0x1ac8460 the Locus reader takes a one-entry map keyed by
`vlt`. It calls 0x1972980 at 0x1ac918e. Probe stops at 0x1ac9193
to inspect the field result at rsp+0xc70, before checking other Locus
fields. The map arm at 0x1972ab5 calls 0x27b6c90. The pair-array arm
at 0x1972b63 calls 0x27db300. Both lead to 0x1aec430, including
through tuple reader 0x1afa960.

The field reader consumes all entries. At 0x2da9379..0x2da93af the
adjacent-key check compares the first 16 bytes, then the last four at
+16, with a 208-byte stride. Sorted outputs pair each external key with
its original duration and deposit time even when every inner address
is 1. Of 30 cases, four return duplicate key. Two others begin with a
duplicate and then contain an invalid duration. Both return invalid
Duration instead. This agrees with the existing UserMap reader's
deferred duplicate check.

20 results use the deque layout and four use a tree. At 0x2da93ed
the cutoff is 64 entries. Cases of 65 and 80 use a tag of i64::MIN
and separate key and value arrays, as in the [compact map
layout](../../RE-009-i11359-compact-locus-vlt/). Substituting 65 for
64 changes a 65-row tree to a deque. Rust returns the sorted logical
map without reproducing this storage choice.

### Implementation and limits

`read_vault_lockups` uses field 12 of the framed Locus. Cargo tests
use encode_named_checkpoint with unrelated slots filled by zero and
read_state_file for actual framing. Missing and misbounded slices are
local checks for manually constructed StateFile inputs. As in the
individual Vault projection, unrelated payloads are skipped.

In cases.tsv each key:row item is a decimal address encoded big-endian
as 20 bytes and a one-based [record number](../vault-rows/records.tsv).
Row 0 denotes 81 af lockup_duration ff. The SHA-256 is over the encoded
field, excluding the Locus prefix. Ordered keys are extracted from
target memory. For each key the probe checks the unmasked lockup bits,
follower address and packed last-deposit clock against that input row.

Static instruction interpretation only. The earlier packet's allocation,
library and error models remain in place, plus memmove at 0x64df568
and a larger bounded allocation arena. Full state integrity, unrelated
Locus fields, native execution and compiled identity remain open. No
coverage change. Next compare multi-follower rows with the same key
and clock checks.

## Reproduce

Run from the repository root with cached crates and the pinned ELF.
The logs omit Cargo build paths. Clippy returned success with ten
existing library warnings outside the new code.

~~~bash
d=research/work-items/RE-010-node115-vault-withdrawal/locus-vlt
r=work/reviews01/vaultouter
mkdir -p "$r"
python3 -B "$d/readback_outer.py" >"$r/confirm.tsv" 2>"$r/confirm.log"
cmp "$d/cases.tsv" "$r/confirm.tsv"
cmp "$d/native.log" "$r/confirm.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
a=(--manifest-path src/node115-abci/Cargo.toml --target-dir work/reviews01/vaultwire/target --offline --locked)
for profile in dev release; do
    cargo test "${a[@]}" --profile "$profile" --test locus_vaults --test state_vaults --test vault_lockups --test state_file --test state_file_forms --test state_trackers --test state_maps --test named_checkpoint
done
cargo clippy "${a[@]}" --test locus_vaults --no-deps
~~~

The negative control rebuilds the returned map with
`vaults.into_values().map(|v| (v.vault_user, v)).collect()`.
The dev `--test locus_vaults` exits 101.
