#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
for pass in a b; do
    base=work/axum-route-115/$pass
    mkdir -p "$base"
    for case in split local reversed bare small neighbor; do
        feature=()
        if [ "$case" != split ]; then feature=(--features "$case"); fi
        cargo +1.95.0 rustc --offline --locked -j5 --release --bin service \
            --target-dir "$base/target" --manifest-path "$p/probe/Cargo.toml" \
            --config profile.release.package.route_probe.codegen-units=1 \
            "${feature[@]}" --message-format=json -- -Csave-temps -Ccodegen-units=4 > "$base/$case.jsonl"
        python3 - "$base" "$case" <<'PY'
from pathlib import Path
import json, shutil, sys
base, case = Path(sys.argv[1]), sys.argv[2]
deps = base / 'target/release/deps'
artifacts = [json.loads(line) for line in (base / (case+'.jsonl')).read_text().splitlines()]
exe, = [Path(a['executable']) for a in artifacts if a.get('executable')]
binpath, = [p for p in deps.glob('service-*') if p.samefile(exe)]
dest = base / case
dest.mkdir(exist_ok=True)
for name in ('route_probe', 'route_state'):
    objects = list(deps.glob(binpath.name+'.'+name+'-*rcgu.o'))
    if case == 'local' and name == 'route_state' and not objects:
        continue
    assert len(objects) == 1, objects
    shutil.copyfile(objects[0], dest/(name+'.o'))
PY
    done
done
