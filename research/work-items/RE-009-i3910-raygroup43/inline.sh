#!/usr/bin/env bash
# Place the inlined and out-of-line version in the same object set.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
d=$(cd "$1" && pwd)
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
rustc +1.95.0 -vV
for kind in small large writer; do
    g=research/work-items/RE-002-node115-elf-root-groups/groups.rs
    if test "$kind" = writer; then g=research/work-items/RE-009-node115-abci-root-node-drop/probe.rs; fi
    f="$d/$kind.rs"
    sed '/^#\[cfg(not(test))\]/,$d' "$g" >"$f"
    sed -n '/^pub fn group</,/^}/p' "$g" | sed 's/^pub fn group</#[inline(always)] pub fn inlined_group</' >>"$f"
    cat "$p/inline.rs" >>"$f"
    (cd "$d"; sha256sum "$kind.rs")
    for profile in outlined solo; do
        for marker in external local; do
            tag="$kind-$marker-$profile"
            cfg=()
            if [[ $kind == small ]]; then cfg+=(--cfg small_payload); fi
            if [[ $marker == local ]]; then cfg+=(--cfg local_marker); fi
            if [[ $profile == outlined ]]; then cfg+=(--cfg outlined); fi
            mkdir "$d/$tag"
            rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=true -Aunexpected_cfgs \
                -Ccodegen-units=16 -Clto=thin --crate-name=pair --crate-type=bin --emit=obj "${cfg[@]}" \
                "$f" --out-dir "$d/$tag"
        done
    done
done
python3 -B "$p/inline.py" "$d"
if test -e "$p/inline.json"; then cmp "$p/inline.json" "$d/inline.json"; fi
(cd "$d"; sha256sum inline.json)
