#!/bin/bash
# Negative controls: rebuild the probe with one source change each and print the size of
# <User<Perp> as Serialize>::serialize for the serde_json pretty serializer (node #115: 445 bytes).
# Usage: controls.sh SCRATCH_DIRECTORY. Nothing is executed apart from the compiler.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
root=$(realpath "$packet/../../..")
out=$(realpath -m "${1:?usage: controls.sh SCRATCH_DIRECTORY}")
size() {
    for o in "$1"/objects/*.o; do nm -S --defined-only "$o"; done | grep "8book_serINtB6_4User.*10serde_json" |
        while read -r _ s _; do echo "$((16#$s)) bytes"; done
}
variant() {
    name=$1; edit=$2
    rm -rf "$out/$name"; mkdir -p "$out/$name"; cp -r "$packet/probe" "$out/$name/probe"
    sed -i "s|\.\./\.\./\.\./\.\./src|$root/src|" "$out/$name/probe/Cargo.toml"
    $edit "$out/$name/probe"
    PROBE="$out/$name/probe" bash "$packet/build.sh" "$out/$name/build" >/dev/null 2>&1
    echo "$name: $(size "$out/$name/build")"
    rm -rf "$out/$name"
}
as_is() { :; }
no_raw_value() { sed -i "s/serde_json = .*/serde_json = \"=1.0.154\"/" "$1/k/Cargo.toml"; (cd "$1" && cargo +1.95.0 generate-lockfile --offline -q); }
clone_ignores_self() { sed -i "s/std::hint::black_box(self); //" "$1/k/src/lib.rs"; }
variant as_is as_is
variant no_raw_value no_raw_value
variant clone_ignores_self clone_ignores_self
