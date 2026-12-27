#!/bin/sh
# SPDX-License-Identifier: MIT
# Keep the changed sources outside the research tree. Run from the repository root.
set -eu
packet=research/work-items/RE-008-i3926-link-fanout
mkdir -p work
root=$(mktemp -d "$PWD/work/fanout.XXXXXXXX")
mkdir -p "$root/research/work-items"
ln -s "$PWD/src" "$root/src"
ln -s "$PWD/research/work-items/RE-008-node115-traced-link-send" "$root/research/work-items/"
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$root/target"
test_packet() {
    cargo +1.95.0 test --message-format short --locked --offline --manifest-path "$1/Cargo.toml" --lib
}
test_packet "$packet"
for case in filter stop copy; do
    dir="$root/research/work-items/$case"
    mkdir "$dir"
    cp "$packet"/Cargo.toml "$packet"/Cargo.lock "$packet"/cases.tsv "$dir/"
    case "$case" in
        filter) change='/^ *push(&link.sender/i\            if !this.traced.contains(\&to) { continue; }' ;;
        stop) change='s@push(&link.sender, message.clone(), this.traced.contains(&to));@if link.sender.try_send(message.clone()).is_err() { break; }@' ;;
        copy) change='s@frame: self.frame.clone(),@frame: std::sync::Arc::new((*self.frame).clone()),@' ;;
    esac
    sed "$change" "$packet/fanout.rs" > "$dir/fanout.rs"
    if test_packet "$dir" > "$dir/result.log" 2>&1; then
        echo "unexpected pass for $case" >&2
        exit 1
    fi
    grep -F 'test tests::recorded_deliveries ... FAILED' "$dir/result.log"
    grep -F 'assertion `left == right` failed' "$dir/result.log"
    echo "$case rejected"
done
