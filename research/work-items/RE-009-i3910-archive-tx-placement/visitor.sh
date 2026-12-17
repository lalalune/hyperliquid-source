#!/bin/bash
# Run at repository root. Keep the tested source and its dependency graph intact.
set -euo pipefail
out=$PWD/${1:?supply an unused directory under work/}
probe=research/work-items/RE-009-node115-archive-index-read
archive=src/node115-db/archive-block
mkdir "$out"
mkdir "$out"/{archive-block,probe,objects}
cp "$archive"/*.rs "$archive"/Cargo.toml "$out/archive-block/"
cp "$probe"/{Cargo.toml,Cargo.lock,build.sh,probe.rs} "$out/probe/"
python3 - "$out" <<'PY'
from pathlib import Path
import re, sys
root = Path(sys.argv[1])
for sub, original in [('archive-block','src/node115-db/archive-block'),
                      ('probe','research/work-items/RE-009-node115-archive-index-read')]:
    p = root/sub/'Cargo.toml'
    def path(m):
        dest = (Path(original)/m[1]).resolve()
        if dest == Path('src/node115-db/archive-block').resolve():
            dest = root/'archive-block'
        return f'path = "{dest}"'
    p.write_text(re.sub(r'path = "(\.\.[^"]*)"', path, p.read_text()))
PY
cat >> "$out/archive-block/lib.rs" <<'RS'

#[inline(never)]
pub fn skip_sequence(input: &[u8]) -> Result<serde::de::IgnoredAny,rmp_serde::decode::Error> {
    let mut decoder = rmp_serde::Deserializer::from_read_ref(input);
    serde::Deserializer::deserialize_seq(&mut decoder, serde::de::IgnoredAny)
}
RS
sed -i '/fn main() {/a\    black_box(node115_archive_block::skip_sequence as fn(_) -> _);' "$out/probe/probe.rs"
deps=$(CARGO_BUILD_JOBS=4 bash "$out/probe/build.sh" "$out")
cp "$deps"/archive_index_read*archive_block*rcgu.o "$out/objects/"
