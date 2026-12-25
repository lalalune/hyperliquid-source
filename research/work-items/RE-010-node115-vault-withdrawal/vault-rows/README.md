# RE-010 #3925 • Vault readback through the last deposit

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Components ABCI and vaults. Base 23dcddd9790a7cdbdf0b8de3fc1bec89d0b1d6bf.

## Evidence

Change types: non-ui
Proof of change: The [lockup field](../lockup-wire/) probe replaced the decoded empty map. Here the native reader builds the populated map from the input bytes. The same memory feeds the binary search and expiry. Swapping entry and deposit clocks in Rust fails the record test.
Test results: All 22 populated records match the projection and expiry. All 24 focused offline tests pass in both dev and release. Two target mutations change the returned timestamp.
Runtime logs: native.log contains the target and FDE hashes, refusal sites and controls. records.tsv contains the actual MessagePack inputs and interpreted results. offline.log contains versions, direct calls, tests and prior failures.

### Observations

At ELF VAs 0x1aed2b5 and 0x1aef037 the Vault reader reaches 0x195d050
for user_states. Calls at 0x195d185 and 0x195d233 reach the address map
and array-of-pairs readers. The latter calls 0x197f290, which calls
0x1949fc0 for the value. The first 24 bytes of that 48-byte value
hold the fraction, basis and signed change. The packed entry and
deposit clocks follow at +0x18 and +0x24. The lock duration remains
at Vault +0x78. The map and array probe inputs include short field names
and aliases, the pool_user alias, dates around midnight, optional fields
omitted, integer, f32 and f64 seconds, and both saturation extremes.

For a single entry the reader produces a deque of 72-byte rows, key
at +0 and value at +0x18. After the read, 0x44acdc0 finds the key via
0x45578e0 and calls 0x15ed960. At a 1/1024 second delay and clocks
7 ns and 15 ns past epoch, the expiry fraction is 976577 ns.
Changing the load at 0x44acf02 to use the entry fraction gives
976569 ns. Reading commission in place of the duration gives 15 ns.

The missing-field path at 0x1aee094 uses the 15-byte lockup_duration
literal. A duplicate selects the same name and format 0x43351a at
0x1aef589. Probe stops precede error formatting. A negative duration
reaches the separate invalid Duration error.

### Implementation and limits

Independent Rust in src/node115-abci/src/state/state_vaults.rs reads
one Vault's timing fields. It uses the existing record macro, address
maps and clock parser. The projection decodes identities, creation,
entry and deposit times and the lock period. Other values are skipped,
so successful projection is insufficient to validate the full Vault.
The companion vaults test checks the returned expiry separately and
requires the wrong clock to disagree on every case.

This is a static instruction interpretation. The field probe's library
and error models remain in place. A bounded bump allocator models the
successful 0x6355830 calls and deallocation is inert. No follower,
clock or duration helper is substituted. Each test uses one account
and a normal relationship. No masks, linked identity, checkpoint
restore or gate change. Next verify the enclosing Locus vlt map,
including more than one vault and repeated keys.

## Reproduce

From the repository root with the authenticated ELF and cached crates.
Cargo logs retain tests and totals, omitting compilation and build paths.
Clippy returned success with ten existing warnings outside the changes.

~~~bash
d=research/work-items/RE-010-node115-vault-withdrawal/vault-rows
r=work/reviews01/vaultrows
mkdir -p "$r"
python3 -B "$d/readback.py" >"$r/again.tsv" 2>"$r/again.log"
cmp "$d/records.tsv" "$r/again.tsv"
cmp "$d/native.log" "$r/again.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
a=(--manifest-path src/node115-abci/Cargo.toml --target-dir work/reviews01/vaultwire/target --offline --locked)
for profile in dev release; do
    cargo test "${a[@]}" --profile "$profile" --test state_vaults --test vault_lockups --test state_trackers --test state_guards --test state_maps --test state_times
    cargo test --offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/reviews01/vaultwire/vault-target --profile "$profile" --test relationship_equity_helper_115 --test persisted_lockups_115
done
cargo clippy "${a[@]}" --test vault_lockups --no-deps
~~~

The clock control swaps the two field destinations in
`fields!(FollowerClocks ...)`. The dev `--test vault_lockups` exits 101.
