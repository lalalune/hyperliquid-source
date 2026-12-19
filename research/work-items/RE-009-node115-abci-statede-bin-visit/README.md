# RE-009: AbciStateDe bin-arm visit_seq (0x47e33c0) from the alt-pair-contexts harness

- Component: `abci` (issue #3923). Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Window: `0x47e33c0..0x47e3434` (116 B, complete `.eh_frame` FDE). It was uncompared on main, and the owner table gives it `component:abci`, class `proved` (rule own-type, AbciStateDe).
- Claim: the harness function is equal to the target outside its four rel32 fields (102 of 116 bytes raw-equal, 16 relocation bytes masked), and every masked field points to the same kind of referent (2 function starts, 2 relocated `.data.rel.ro` objects). This is a relocation-qualified match of one window. It is partial evidence for the component gate.

## Observations (offline.log)

- The body calls one element reader (`0x4e17fd0`, still uncompared), stores tag 9 with the 8-byte element on success and copies the 32-byte error otherwise. If the element is absent (zero), it tail-calls `serde_core::de::Error::invalid_length` (`0x47d2d20`, registered as vendored-crates) with length 0 and a `&str` Expected.
- That `&str` (`0x6497c68` points to `0x90f090`, length 0x21) reads `struct AbciStateDe with 1 element`. This is the text serde derive writes for a one-field struct named `AbciStateDe`, so the name comes from #115, not from the harness.
- The only caller is `0x4badc01` inside `0x4bacee0`, the registered abci window `node115-alt-pairctx-4bacee0` (rmp-serde `any_inner` for the AbciStateDe visitor). RE-015-node115-join-chain-decode calls it the bin arm.
- No other 116-byte FDE has the same bytes outside the four fields. The other two `any_inner` copies (`0x1b44f30`, `0x3266520`) have no out-of-line twin.

## Source

The function comes from the unchanged harness of `research/work-items/RE-008-alt-pair-contexts` (`harness/l/src/abci.rs`: `#[derive(De)] pub struct AbciStateDe { pub exchange: Box<Exchange> }`). It is `<AbciStateDe as Deserialize>::deserialize::__Visitor::visit_seq::<SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>>`, which rmp-serde reaches for a msgpack bin payload.

The census of that packet did not take the window. Its attribution rule needs a record name in the operands of the body itself, but here the name sits one pointer away (behind the `&str` Expected), and the rule skips derived `visit_seq` methods. `select.py` adds that one check and writes a census-format `census.json` and `bodies.bin`. `census.py --packet <this dir> --register` registered the window as `node115-abci-sdbin-47e33c0`.

## Inference and limits

- `Exchange` is the layout stand-in of the harness packet. The bytes of this window do not depend on its contents beyond the 8-byte `Box`.
- Relocation fields stay masked. The element reader `0x4e17fd0` (378 B) is not reproduced by this harness and stays open.
- No gate change. `total_function_windows` is not recorded.

## Replay from the repository root

```sh
p=research/work-items/RE-009-node115-abci-statede-bin-visit
d=work/target-alt-pairs/x86_64-unknown-linux-gnu/release/deps
CARGO_TARGET_DIR=work/target-alt-pairs RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --manifest-path research/work-items/RE-008-alt-pair-contexts/harness/Cargo.toml --release --offline --locked --target x86_64-unknown-linux-gnu
python3 $p/select.py $d
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild $d
python3 tools/run_tests.py --only tests/test_abci_statede_bin_visit_115.py
```

The build ends with the expected link error (undefined `_rjem_*` allocator symbols). The objects being compared are written before that step. No captured program is executed.
