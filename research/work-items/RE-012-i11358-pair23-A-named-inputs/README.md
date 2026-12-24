# RE-012 · Part of #11358 · Named checkpoint inputs to the #115 root

The ABCI and node-runtime question is which root inputs can be recovered directly from a named MessagePack file before any startup rewrite. The target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Reconciled against `235301406f18926c24928a38a6b54c74c360257e`. The original test log covers the earlier implementation on `7f21f18d2f99514a8d8d5c84635931ecb883bada`. The reconciled source requires a new test run. The file in this packet is synthetic. Unexamined values deliberately use nil. It cannot initialize a node.

## Evidence

All addresses below are ELF virtual addresses. The static checks in [offline.log](offline.log) authenticated the ELF, checked 606 instruction pins in both named writers and the capture setup, verified the 16 Locus and 13 Context children, and distinguished the two height fields, hardfork pair and clock destinations. See the [original instruction bytes](../RE-009-node115-checkpoint-to-root-slots/records.json), [ordered Locus and Context captures](../RE-009-node115-locus-context-root-captures/captures.tsv) and [Context reader and writer checks](../RE-009-node115-msgpack-context-projection/verify.py). At `0x5480ac7` the writer calls `0x4d93030` with the Locus base. The Context reader at `0x30d1c60` is called at `0x332c805`. Visitor `0x43037c0` takes Context height from +0x28 as child 2. Hardfork height at +0x10 is child 0. The raw root capture at `0x4e34ce0` has no pointer for the writer's extra `aux` key.

The following target records supply the individual field semantics. Only the three static checks listed in Reproduce were rerun here. The Rust tests also consume interpreted map-reader records in the existing scalar, clock, guard and auction tests.

| Inputs | Native boundaries and prior evidence |
| --- | --- |
| 12, 13, 17, 23–26, 37, 38, 46, 50, 55 | [Scalar reader at 0x2fd7260](../RE-012-i11358-state-file-scalars/README.md), [byte and word writers](../RE-009-node115-rmp-exchange-direct-leaves/README.md), [limits and optional height](../RE-009-node115-rmp-exchange-limit-leaves/README.md) |
| 4, 5, 11, 14–16, 20, 33, 43, 45 | [Guard order at 0x46f4560](../RE-009-node115-rmp-exchange-bucket-guards/README.md), [duration and optional clocks](../RE-009-node115-rmp-funding-error-guard/README.md), [signed seconds and unsigned nanos at 0x141b1e0](../RE-009-node115-rmp-exchange-times/README.md) |
| 26–30, 47 | [Quantity wrappers](../RE-009-node115-rmp-exchange-quantity-subtrees/README.md), [auction reader](../RE-012-i11358-state-file-gas-auctions/README.md), [option and zero-byte leaves](../RE-009-node115-rmp-auction-full-subtrees/README.md) |
| 37, 42, 51, 54 | [Six limits in visitor order at 0x44e7560](../RE-009-node115-rmp-risk-settings-root/README.md), [four hil children](../RE-009-node115-rmp-hil-root/README.md), [optional Address](../RE-009-node115-rmp-pmi-slot-compare/README.md) |
| 7, 44 and 0.9 | [Ordered Address sets](../RE-009-node115-rmp-exchange-address-sets/README.md), [Locus qus](../RE-009-node115-rmp-locus-qus-root/README.md) |
| 0.5, 0.6, 0.13, 0.14 | [Locus scalars](../RE-009-i11359-locus-scalar-root/README.md) |

## Implementation and comparison

`StateFile::root_inputs` in `src/node115-abci/src/state/state_file_inputs.rs` derives **32/59 top-level slots** and **6/16 Locus children** on the fixture. The latter include all 13 Context children. All 32 projected Exchange fields use the existing typed readers, including the [seven record and address readers](../RE-012-i11358-state-file-small-records/README.md). The five address maps and four tracker diagnostics remain separate from these projections. Locus accepts bounded named writer forms. These stricter admission checks, including no trailing bytes, exact Context keys, finite scalar limits and unique Locus qus members, are local restrictions. Native rejection of every other encoding has not been established. Missing top-level fields stay unknown even when native defaults may exist. Explicit nil keeps the tag at child 1, and present zero supplies its own child 0. Exchange sets 7 and 44 use the deduplicated, byte-ordered BTreeSet supplied by the newer readers. Locus qus preserves the named writer order.

`Node115RootReport::from_state_file` transfers the captures and decoded height to the existing complete-root gate. Neither startup restoration nor the local ledger is used. The CLI framing function adds counts and height, leaving actual reachability unverified. The existing CLI exit remains 4.

[oracle.py](oracle.py) constructs [named.rmp](named.rmp) from the byte-pinned key map with a fixed synthetic payload. It independently specifies preimages in raw visitor order, using the pinned Python BLAKE3 reference and its six vector checks. The Rust comparison checks every serialized subtree byte in [oracle.tsv](oracle.tsv), including row order and omissions. No masks, source-body byte match, two-build result, relocation closure or whole-ELF claim. Only static input checks and the independently authored Rust code executed. No network, chain, signing, service or Docker operations.

## Reproduce

From the repository root after applying the patch, use a fresh target directory. The earlier host run used isolated copies of the two crates with the same locked path dependencies. The commands below use the corresponding integrated paths.

```sh
p=research/work-items/RE-012-i11358-pair23-A-named-inputs
python3 -B research/work-items/RE-009-node115-checkpoint-to-root-slots/verify.py
python3 -B research/work-items/RE-009-node115-locus-context-root-captures/verify.py
python3 -B research/work-items/RE-009-node115-msgpack-context-projection/verify.py
python3 -B "$p/oracle.py"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
export CARGO_TARGET_DIR="$PWD/work/11358-named-inputs"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_file_inputs --test state_file --test state_file_forms --test state_scalars --test state_guards --test state_times --test state_gas_auctions
cargo +1.95.0 check --offline --locked --manifest-path src/node115-abci/Cargo.toml --target x86_64-unknown-linux-gnu --test state_file_inputs
lib="$CARGO_TARGET_DIR/debug/deps"
rustc +1.95.0 --edition 2024 -L dependency="$lib" --extern node115_abci="$(echo "$lib"/libnode115_abci-*.rlib)" --crate-type=rlib src/hl-node/src/abci_state_file.rs -o "$CARGO_TARGET_DIR/libabci_state_file.rlib"
rustc +1.95.0 --edition 2024 -L dependency="$lib" --extern abci_state_file="$CARGO_TARGET_DIR/libabci_state_file.rlib" "$p/frame.rs" -o "$CARGO_TARGET_DIR/frame"
"$CARGO_TARGET_DIR/frame" "$p/named.rmp"
shasum -a 256 -c "$p/MANIFEST.sha256"
```

For the before control, compile the same framing function from the base revision in the first rustc command, keeping the same ABCI library, fixture and harness. The original count assertion failed on the earlier base and passed with the earlier implementation. Paths in [offline.log](offline.log) have been shortened to remove host-specific locations. Rust 1.95.0 on Darwin arm64 ran 38/38 focused ABCI tests against the earlier implementation, including five new tests. The reconciled tests additionally check deduplication and the nonzero daily range constraint. They cover nil versus zero versus an omitted key, swapped addresses, duplicate entries, a height-only mutation, negative zero, malformed fields, positional records and trailing data. The earlier locked Linux x86-64 cross-check passed. It did not execute a Linux binary. Existing files have unrelated rustfmt differences outside these edits.

## Results and limitations

The test above links the actual framing module directly. The full hl-node binary and the additional integration assertions still require the Linux build with native RocksDB. Run `cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file --test checkpoint_root --test checkpoint_state_file_inputs`. No full Linux or container result is claimed here.

27 slots including grouped slot 0 remain missing. Ten Locus children have no input in this projection. No actual #115 state file, authenticated same-height export, root parity, block replay, recovery or image digest is supplied. No acceptance gate changes. Next, connect the named Locus counter and activity records to child 10 and check against a same-height export when an authorized fixture is available.
