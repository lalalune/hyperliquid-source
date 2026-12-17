#!/bin/sh
set -eu
p=research/work-items/RE-001-i3906-foundation-ownership-grace-carry
mkdir -p work/i3906-grace
python3 "$p/check.py"
rustc --test -C opt-level=2 -C overflow-checks=yes "$p/checks.rs" -o work/i3906-grace/checks
work/i3906-grace/checks
(cd "$p" && sha256sum -c MANIFEST.sha256)
