#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
mkdir -p work
tmp=$(mktemp -d work/pending-tree.XXXXXXXX)
echo "$tmp"
mkdir "$tmp/slot"
cp -R research/work-items/RE-010-node115-agent-approve-partial/probe "$tmp/slot/"
probe="$tmp/slot/probe"
cp "$here/Cargo.lock" "$probe/"
cp research/work-items/RE-010-node115-agent-prune-retain/probe/found/Cargo.toml "$probe/found/"
sed -i 's/2\.7\.1/2.10.0/g;s@hold-reserve/vendor/indexmap@hold-release/vendor/indexmap@' "$probe/Cargo.toml" "$probe/found/Cargo.toml"
python3 - "$probe" "$here/pending.rs" <<'PY'
from pathlib import Path
import sys
probe = Path(sys.argv[1])
main, lib = probe / "src/main.rs", probe / "found/src/lib.rs"
base = main.read_text().replace("Eq, Hash, PartialOrd", "Eq, PartialOrd")
approval = Path("research/work-items/RE-001-agent-approve-3be8990/approval.rs").read_text()
s = base[:base.index("mod ap {")] + approval + "\n" + base[base.index("/// Shape"):]
upstream = lib.read_text() + "\n"
for start, stop in [
    ("#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]", "#[derive(Debug, Clone, Copy, PartialEq, Eq)]"),
    ("impl Address {", "impl Tracker {"),
    ("// The key", "mod ap {"),
]:
    item = s[s.index(start):s.index(stop)]
    upstream += item.replace("Address([u8;", "Address(pub [u8;")
    s = s.replace(item, "")
s = s.replace("use indexmap::IndexMap;", "use indexmap::IndexMap;\nuse found::Address;")
item = s[s.index("#[derive(Debug, Clone, Copy, PartialEq, Eq)]"):s.index("pub struct Agent")]
s = s.replace(item, "use found::MainAgent;\n")
upstream += item.replace("until:", "pub until:").replace("address:", "pub address:")
s = s.replace("fn main() {", """#[inline(never)]
fn remember(s: &mut BTreeSet<Address>, u: Address) { s.insert(u); }
fn main() {
    black_box(found::add_reverse as fn(&mut IndexMap<Address,Address>,Address,Address) -> Option<Address>);
    black_box(found::add_primary as fn(&mut IndexMap<Address,MainAgent>,Address,MainAgent) -> Option<MainAgent>);
    black_box(remember as fn(&mut BTreeSet<Address>,Address));
    black_box(found::add_pending as fn(&mut IndexMap<Address,found::Pending>,Address,found::Pending) -> Option<found::Pending>);""")
main.write_text(s)
lib.write_text(upstream + Path(sys.argv[2]).read_text())
PY
for out in first second; do
    cargo +1.95.0 rustc --locked --offline --release -j5 --manifest-path "$probe/Cargo.toml" \
        --target-dir "$tmp/$out" -- -Ccodegen-units=6 -Clink-arg=-Wl,--emit-relocs >"$tmp/$out.log" 2>&1 ||
        { tail -20 "$tmp/$out.log" >&2; exit 1; }
done
