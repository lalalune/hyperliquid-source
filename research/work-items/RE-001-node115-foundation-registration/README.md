# RE-001 Process-wide registration and release

Target Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus Foundation changes. The [daily stream](../RE-001-node115-foundation-daily-liner/README.md) uses the retrying registration entry. This packet resolves the strict entry, token release and duplicate-key cleanup using the [same token implementation](../../../src/node115-base/src/registration/token.rs).

## Evidence

The two entries call the same 359-byte insertion at `0x153a130`. The strict constructor's duplicate branch calls `0x1569a40` to release the lock before reporting `Singleton already created` with the requested name. On success the token stores the borrowed group at 24, the owned name at zero and a zero at 40. Release reconstructs the joined key before locking. A failed removal reports `Singleton never created` with the joined key. The two panic locations resolve to lines 12 and 46 of base/src/singleton_set.rs. The compact template at `0x440f12` preserves literal double colons inside either argument. Different pairs of strings can therefore represent the same key.

The acquired byte and tree are at `0x64ffe60` and `0x64ffe68` in zero-initialized storage. Each PC-relative binding to the Rust static names the same 32-byte NOBITS object and the addend selects the byte or the tree. Calls through `0x64e01f8` and `0x64e0f38` reach the lock and unlock slow paths. The replay uses published parking_lot 0.12.3 and lock_api 0.4.14 based on these bindings and the existing unlock comparison. These versions reproduce the application bodies. Exact upstream version identity remains open.

| Complete FDE | Raw equal / bytes | Four-byte fields | Attribution |
| --- | ---: | ---: | --- |
| 0x1560e30 | 346 / 442 | 25 | Foundation strict registration |
| 0x1570bf0 | 252 / 347 | 24 | Foundation release |
| 0x1569a40 | 15 / 19 | 1 | core guard drop glue |

[Comparisons](records.json) retain raw target bytes and the relocation fields for the [reconstructed object bytes](rebuilt.hex). Every unmasked byte in these three bodies matches. The map insert and remove, two entry operations, two formatters and unlock slow path recheck earlier coverage. The 887-byte function-pointer retry probe differs from the 895-byte target. The lock slow path is 1,709 bytes against 1,693 and includes relocation type 22. Its entire section is retained without masking or credit. The normal Cargo release partition also produced different constructor and destructor lengths of 462 and 352 bytes.

The offline base crate uses the standard mutex with poison recovery. A clean offline experiment with even an optional registry dependency required an unavailable index. This replay locks the external dependency separately. The standard and parking_lot builds use the same token code and run its two concurrency and lifetime tests. Only the parking_lot object replay contributes byte evidence. No lock backend or whole-component equivalence is assumed.

## Replay

Use Bash, Rust 1.95.0 on Linux x86-64 and the cached inputs pinned by Cargo.lock. Code in this packet is MIT. Upstream dependencies retain their respective terms. The probe keeps the destructor of a guard for a supplied mutex as well as the global mutex reachable. With only one static lock the compiler specialized the cleanup to 30 bytes. No captured executable runs.

```bash
set -e
w=work/foundation-wave20-integrated
p=research/work-items/RE-001-node115-foundation-registration
for build in a b; do
    export CARGO_TARGET_DIR="$PWD/$w/registration-$build"
    d=$CARGO_TARGET_DIR/release/deps
    cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --release --offline --locked
    out=$CARGO_TARGET_DIR/replay
    mkdir -p "$out"
    rustc +1.95.0 --crate-name park --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=16 -C lto=thin -C save-temps \
        --out-dir "$out" -L "dependency=$d" --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/main.rs"
    python3 "$p/verify.py" "$out"
    cargo +1.95.0 test --manifest-path "$p/Cargo.toml" --offline --locked --release
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --lib token_tests
```

[Offline log](validation.txt) includes two clean comparisons, rejection of changed opcodes, a redirected tree field, changed diagnostics and lock bindings. Four simultaneous holders retain exactly one unsuffixed name. A nested registration in the suffix callback proves the first lock has been released.
