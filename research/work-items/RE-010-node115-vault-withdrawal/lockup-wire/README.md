# RE-010 #3925 • Vault lockup precision across MessagePack readback

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Vaults and ABCI native state. Reference b64a2e31a2fb083f504508d2bfbb196827d1177d.
This follows [follower-lock](../follower-lock/) and the required-field
finding in [the second Vault reader](../../RE-001-node115-l1-vault-twin/).

## Evidence

Change types: non-ui
Test results: 377 distinct inputs per reader, including every first marker, 40 field writes and 40 full Vault readbacks. All 18 focused offline Cargo tests passed in dev and release.
Proof of change: Converting the decoded value to u32 loses fractions and negative zero. Both field tests fail that control. Five one-byte target changes affect the key, type, byte order, sign or zero acceptance.
Runtime logs: target.log records the static comparisons and FDE digests. offline.log retains the direct calls, Rust input hashes, prior failure, control and test results. records.tsv and writers.tsv are the byte-level comparisons.

### Observations

ELF VAs. At 0x28b9bfa the 13-field writer loads the qword at vault
+0x78 into RDX and calls 0x293d950. Byte +27 of the serializer selects
an optional 15-byte fixstr key `lockup_duration`. The value begins with
0xcb at 0x293d9be. The bswap and store at 0x293d9d2 and 0x293d9d5
preserve the eight bytes in big-endian order, even for a NaN.

At 0x1aed4a5 the map arm calls 0x2787a20. At 0x1aef1b5 the sequence
arm calls 0x18b8400, which decrements the remaining element count and
calls the same duration reader at 0x18b841a. Both reach 0x3423120
via RELATIVE slot 0x64e2228. Signed and unsigned integers, f32 and f64
produce a candidate double. At 0x2787abd..0x2787b0f the bit tests admit
both zeros and every positive finite value including subnormals. Others
take the error path identifying `invalid Duration` at 0x452a10.

For each of 20 supplied words, replay inserts the field writer's actual
output in synthetic named and positional 13-field Vault records. It
interprets the entire 0x1aec430 reader in each form. The twelve other
fields include empty strings, the epoch, empty user states, a normal
relationship and status D. Of the 40 records, 12 fail before conversion.
All 28 successes preserve the word at +0x78. To test its consumer,
replace just the empty user map at +0x50 with one synthetic follower
at the epoch. Both forms give the same packed expiry at 0x44acdc0.
For instance the word 0x3f50000000000000 stores 1/1024 seconds and
adds 976,562 ns. Positive 2^64 seconds reaches the signed nanosecond
cap, while f64::MAX overflows the microsecond retry and adds zero.

## Implementation and comparison

Independent Rust in src/node115-abci/src/state/state_vaults.rs appends
the field and reads its value through the existing duration helper.
The tests replay all rows and compare accepted expiries in src/vaults.
records.tsv has input hex (empty for EOF), the returned bits or refusal
code, and bytes consumed on success. writers.tsv has the raw qword,
the two field encodings and date, seconds and nanoseconds after readback.
A dash means the reader refused the word. No bytes are masked.

Static Python instruction interpretation only. Writer probes start with
spare capacity and a three-byte prefix. The RE-012-i11358-state-file-scalars
model supplies the f32 widening block and error naming. The interpreter
also models the two 32-bit signed conversions, memcpy, comparisons and
two allocating error constructors. Error text formatting remains open.
No compiled identity, full Vault codec, complete checkpoint or coverage
gate is claimed. The local hl-node tuple format remains separate.
Next recover the enclosing record's duplicate, missing and defaulted
fields and the nested user state timestamps.

## Reproduce

From repository root with the authenticated ELF and cached crates. Versions
are in offline.log. The Rust logs omit dependency build paths. Clippy
returned success with ten pre-existing warnings outside the new files.

~~~bash
d=research/work-items/RE-010-node115-vault-withdrawal/lockup-wire
r=work/reviews01/vaultwire
mkdir -p "$r"
python3 -B "$d/replay.py" "$r/confirm" >"$r/target.log"
cmp "$d/target.log" "$r/target.log"
cmp "$d/records.tsv" "$r/confirm/records.tsv"
cmp "$d/writers.tsv" "$r/confirm/writers.tsv"
(cd "$d" && sha256sum -c MANIFEST.sha256)
args=(--manifest-path src/node115-abci/Cargo.toml --target-dir "$r/target" --offline --locked)
for profile in dev release; do
    cargo test "${args[@]}" --profile "$profile" --test state_vaults --test state_scalars --test state_records --test state_guards
    cargo test --offline --locked --manifest-path src/vaults/Cargo.toml --target-dir "$r/vault-target" --profile "$profile" --test relationship_equity_helper_115
done
cargo clippy "${args[@]}" --test state_vaults --no-deps
~~~

The whole-second control uses `f64::from(f64::from_bits(bits) as u32)`
in place of `f64::from_bits(bits)` in decode_lockup_duration. The dev
`--test state_vaults` exits 101 on that temporary copy.
