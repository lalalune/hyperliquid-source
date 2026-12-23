#!/usr/bin/env bash
# Use the completed signed-size probe as input. Do not modify that build.
set -euo pipefail
dir=$2
[[ "$dir" =~ ^work/[a-zA-Z0-9_-]+$ ]] && [[ ! -e "$dir" ]] || exit 2
mkdir "$dir"
cp -r "$1/probe" "$dir/"
d=$dir/probe
sed -i 's/Market(pub u64)/Market(pub usize)/' "$d/pairs/src/lib.rs"
case ${3:-readers} in
    readers|no-raw)
        sed -i 's|node-runtime/vendor/memchr-2.8.3|global-constants/vendor/memchr-2.8.2|' "$d/Cargo.toml"
        sed -i '/^name = "memchr"$/{n;s/2.8.3/2.8.2/;}' "$d/Cargo.lock"
        echo "96fed42d7e480d180d262d7983da674cdfba1585592806430013b9e55a40f767  $d/Cargo.lock" | sha256sum -c -
        ;;
    original-memchr)
        echo "84705bcc42de6a2bc6e766e5183b9075a50b3d955a2f667bc99b36fe32757719  $d/Cargo.lock" | sha256sum -c -
        ;;
    *) exit 2 ;;
esac
if [[ ${3:-readers} == readers ]]; then
    cat >> "$d/src/main.rs" <<'RS'
#[no_mangle]
pub fn retain_readers() {
    use serde_json::de::Read;
    black_box(<StrRead as Read>::parse_str_raw as *const ());
}
RS
fi
RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc -j4 --manifest-path "$d/Cargo.toml" --offline --locked --release --quiet --target-dir "$dir/second" --features drop_by_reference -- -Ccodegen-units=16 -Csave-temps -Clinker=true
