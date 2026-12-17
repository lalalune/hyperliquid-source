set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
d=$(dirname "$0")
c=src/node115-owned-frame-send
deps=$c/target/debug/deps
for variant in base early reverse; do
    case "$variant" in
        base) git show aaa7b2db78d1ba01e9f0fcfe062772a7229f915f:$c/lib.rs >"$tmp/lib.rs";;
        early) sed 's/Some(bytes),/None,/' "$c/lib.rs" >"$tmp/lib.rs";;
        reverse) sed '/^    wire: Vec<u8>,/{N;s/\(.*\)\n\(.*\)/\2\n\1/;}' "$c/lib.rs" >"$tmp/lib.rs";;
    esac
    r=(rustc +1.95.0 --edition 2024 -L dependency="$deps")
    "${r[@]}" --crate-type rlib --crate-name node115_owned_frame_send "$tmp/lib.rs" --extern node115_tcp_frame_plan="$(ls "$deps"/libnode115_tcp_frame_plan-*.rlib | head -1)" --extern node115_write_progress="$(ls "$deps"/libnode115_write_progress-*.rlib | head -1)" -o "$tmp/libsender.rlib"
    build=("${r[@]}" "$d/probe.rs" --extern node115_owned_frame_send="$tmp/libsender.rlib" -o "$tmp/probe")
    echo "$variant"
    if [[ $variant = base ]]; then
        if "${build[@]}" 2>"$tmp/out"; then exit 1; fi
        grep 'error.*from_selected' "$tmp/out"
    else
        "${build[@]}"
        if "$tmp/probe" 2>"$tmp/out"; then exit 1; fi
        grep -A2 'assertion.*failed' "$tmp/out"
    fi
done
