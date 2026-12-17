# RE-010 — Which child keys contribute to vault equity?

Component `vaults`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `38f2243a60fc2d8e58edecd8587ae0fb03370bc6` includes #11084.
The two Rust loops now account for every stored key after the initial lookup.

## Observations

[Raw disassembly and FDE ranges](windows.log) use ELF virtual addresses.
For mode 2 with a nonempty tree, the two routines read the 20-byte address at
vault +0x8c first. Each tree key then supplies a separate argument to
`0x44a9430`. The add and signed overflow branch follow the call directly.
Neither loop tests key equality with the initial address.

| FDE range (end exclusive) | Initial call | Per-key call | Add | Count decrement |
| --- | --- | --- | --- | --- |
| `0x44ae810..0x44af2e1` | `0x44ae909` | `0x44aeb1c` | `0x44aeb24` | `0x44aeb33` |
| `0x44ab4a0..0x44abfaf` | `0x44ab4e5` | `0x44ab6ea` | `0x44ab6f2` | `0x44ab6fe` |

[Static results](cases.log) use the existing [move](../vaults-move-core-115/README.md)
and [withdraw](../vaults-withdraw-gate-115/README.md) interpreters. Each call
column shows one byte per address, repeated 20 times in the fixture. The
amount stub returns 600,000,000 for `aa` and 400,000,000 for `dd`.
With distinct leaf keys `[aa, dd]`, both traces read `aa, aa, dd`. At
`0x44aee4c` the settlement argument is 1,600,000,000. The withdrawal record
carries 100,000,000 taken and ratio 0.0625. The [base failure](before.log)
shows both Rust totals at 1,000,000,000 and ratio 0.1 on this same input.

## Reproduce

Run from the repository root with Bash and the versions in [suite.log](suite.log).
Use a fresh scratch directory for the base. Only the integration test is replaced
there, so the [corrected run](after.log) uses identical assertions.

```bash
packet=research/work-items/RE-010-node115-vault-aggregation
bin=artifacts/node/115/hl-node
sha256sum "$bin"
readelf -wf "$bin" | grep -E 'pc=0*44a(e810|b4a0)'
for range in 44ae8f5:44ae94d 44aeaf7:44aeb3c 44ab4d6:44ab51b 44ab6ca:44ab707; do
    objdump -w -M intel -d --start-address=0x${range%:*} --stop-address=0x${range#*:} "$bin"
done
PYTHONPATH=tools python3 -B "$packet/cases.py"
export RUSTUP_TOOLCHAIN=1.95.0
mkdir -p work
before=$(mktemp -d -p work)
git archive 38f2243a60fc2d8e58edecd8587ae0fb03370bc6 src/{vaults,node115-vault-{address,create-context,identity-guards,redistribution,weight-update},node115-sponge-permutation} | tar -xf - -C "$before"
cp src/vaults/tests/integration.rs "$before/src/vaults/tests/"
cargo test --locked --offline --quiet --manifest-path "$before/src/vaults/Cargo.toml" --test integration vault_aggregation_visits_every_stored_key -- --exact --test-threads=1
# Expected failure above, exit 101. Run the same test against the corrected code.
cargo test --locked --offline --quiet --manifest-path src/vaults/Cargo.toml --test integration vault_aggregation_visits_every_stored_key -- --exact --test-threads=1
cargo test --locked --offline --quiet --manifest-path src/vaults/Cargo.toml -- --test-threads=1
cargo test --locked --offline --quiet --release --manifest-path src/vaults/Cargo.toml -- --test-threads=1
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

## Limits

Four synthetic leaves per gate, eight static checks passed. Both Rust profiles
passed 15/15 integration tests. The ordinary single child is a control. The
last two leaves deliberately violate inferred B-tree set uniqueness. Even
the distinct leaf containing the initial key has no proven construction path.
The withdrawal vector represents traversal order. The move model retains
its existing sort. No malformed ordering or new validation policy is inferred.

The evaluators interpret authenticated bytes with stubbed amount, settlement,
time and balance operations. No captured execution, compiled-byte comparison,
normalization, whole-node equivalence or gate change. Next, trace the child-set
writers to establish whether they can insert the initial address.
