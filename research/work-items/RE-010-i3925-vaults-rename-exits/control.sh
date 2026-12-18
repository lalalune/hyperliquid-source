set -eu
d=research/work-items/RE-001-i3925-vaults-subaccount-modify-cleanup
out=$PWD/$1
export CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps'
for variant in reference256 deref256 deref3; do
    cp -R "$out/harness" "$out/$variant"
    case "$variant" in
        *256) cp "$d/harness/Cargo.toml" "$out/$variant/Cargo.toml";;
    esac
    case "$variant" in
        deref*)
            sed -i -e 's/action.name.as_ref()/action.name.as_deref()/' -e '/let name = name.as_str();/d' "$out/$variant/l1/src/sub_account.rs";;
    esac
    cargo +1.95.0 build --release --offline --locked -j 5 --target x86_64-unknown-linux-gnu \
        --target-dir "$out/controls" --manifest-path "$out/$variant/Cargo.toml"
    cp "$out/controls/x86_64-unknown-linux-gnu/release/hl_i3925_b1_bin" "$out/$variant.elf"
done
