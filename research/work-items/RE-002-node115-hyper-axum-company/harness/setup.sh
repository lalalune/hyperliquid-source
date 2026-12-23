# Source trees of the two forks: hyper 0.14.16 with the recovered patch and three fewer lines in common/buf.rs, and hyper-tls 0.5.0.
# Usage: bash setup.sh DEST (needs hyper 0.14.16 and hyper-tls 0.5.0 in the cargo registry cache, see README)
set -eu
here=$(cd "$(dirname "$0")" && pwd); dest=$1
reg=$(dirname "$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 | head -1)")
mkdir -p "$dest/z_forks" "$dest/src"
cp "$here/Cargo.toml" "$here/Cargo.lock" "$dest/"
for c in hyper-0.14.16:hyper-fork hyper-tls-0.5.0:hyper-tls-fork; do
    t=$dest/z_forks/${c#*:}; rm -rf "$t"; cp -r "$reg/${c%:*}" "$t"; chmod -R u+w "$t"
    (cd "$t" && rm -f Cargo.lock .cargo-ok Cargo.toml.orig .cargo_vcs_info.json)
done
(cd "$dest/z_forks/hyper-fork" && patch -s -p1 < "$here/../../RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch")
python3 - "$dest/z_forks" <<'PY'
import re, sys
f = sys.argv[1]+'/hyper-fork/src/common/buf.rs'
s = open(f).read()
a = '        BufList {\n            bufs: VecDeque::new(),\n        }\n'
b = '        debug_assert!(buf.has_remaining());\n'
assert s.count(a) == 1 and s.count(b) == 1
open(f, 'w').write(s.replace(a, '        BufList { bufs: VecDeque::new() }\n').replace(b, ''))
f = sys.argv[1]+'/hyper-tls-fork/Cargo.toml'
s = re.sub(r'\[dev-dependencies\.[^\]]*\]\n(?:(?!\[).*\n?)*|\[\[(?:example|test)\]\]\n(?:(?!\[).*\n?)*', '', open(f).read())
s = s.replace('[dependencies.hyper]\n', '[dependencies.hyper]\npath = "../hyper-fork"\n')
open(f, 'w').write(s)
PY
