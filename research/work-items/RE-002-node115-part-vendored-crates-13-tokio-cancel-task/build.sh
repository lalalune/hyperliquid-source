#!/bin/bash
set -euo pipefail
# Compile the existing locked storage probe in an isolated directory. No execution.
p=research/work-items/RE-009-node115-archive-joins
t="$(realpath -m "${1:?usage: build.sh NEW_DIRECTORY}")"
mkdir "$t"
mkdir "$t"/{archive-block,probe,lib}
cp "$p"/{Cargo.toml,Cargo.lock,probe.rs} "$t/probe/"
cp src/node115-db/archive-block/{Cargo.toml,*.rs} "$t/archive-block/"
python3 - "$t" "$p" <<'PY'
import re, sys
from pathlib import Path
root, probe = map(Path, sys.argv[1:])
archive = Path('src/node115-db/archive-block').resolve()
for child, src in [('archive-block', archive), ('probe', probe)]:
    f = root/child/'Cargo.toml'
    def rewrite(m):
        path = (src/m[1]).resolve()
        if path == archive:
            path = root/'archive-block'
        return f'path = "{path}"'
    f.write_text(re.sub(r'path = "(\.\.[^"]*)"', rewrite, f.read_text()))
f = root/'archive-block/reader.rs'
s = f.read_text().replace('    fn point(&self', '    #[track_caller]\n    fn point(&self')
f.write_text(s.replace('    pub fn block(&self', '    #[inline]\n    pub fn block(&self'))
f = root/'probe/probe.rs'
s = f.read_text().replace('../../../src', str(Path('src').resolve()))
s = s.replace('pub use node115_archive_block::{checked, reader, stored};',
              'pub use node115_archive_block::{checked, stored};\n'
              '#[path = "../archive-block/reader.rs"]\nmod reader;\nuse reader::BlockReader;')
f.write_text(s.replace('checked::CheckedArchiveRow, reader::BlockReader', 'checked::CheckedArchiveRow'))
PY
ar rcs "$t/lib/librocksdb.a"
ar rcs "$t/lib/libsnappy.a"
export CARGO_TARGET_DIR="$t/target" CARGO_BUILD_JOBS=4
export ROCKSDB_LIB_DIR="$t/lib" SNAPPY_LIB_DIR="$t/lib" ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all -C link-arg=-Wl,--emit-relocs"
cargo +1.95.0 rustc --bin block-join --locked --release \
  --manifest-path "$t/probe/Cargo.toml" -- -C codegen-units=2 -C opt-level=3
nm -SC "$t/target/release/block-join" | grep 'task::raw::poll$'
nm -S "$t/target/release/block-join" | grep harness11cancel_task
