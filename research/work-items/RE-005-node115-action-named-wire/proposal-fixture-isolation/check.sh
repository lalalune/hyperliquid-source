set -euo pipefail
d=$(dirname "$0")
c=src/node115-governance-codec
export CARGO_TARGET_DIR=$(mktemp -d)
trap 'rm -rf "$CARGO_TARGET_DIR"' EXIT
sha256sum "$c/src/proposal_tests.rs" "$c/Cargo.lock"
python3 -B -m unittest discover -s tests -p test_audit_i8595_source_license_bom_115.py
bash "$(dirname "$d")/proposal-value-stream/test.sh"
cargo rustc --offline --locked --manifest-path "$c/Cargo.toml" --release --lib -- --emit=obj
python3 - "$CARGO_TARGET_DIR" "$d" <<'PY'
from pathlib import Path
import sys,re
obj, = (Path(sys.argv[1])/'release/deps').glob('node115_governance_codec-*.o')
data=obj.read_bytes()
assert data[:4]==b'\x7fELF'
logs = re.findall(r'include_str!\(\s*"([^"]+)"',Path('src/node115-governance-codec/src/proposal_tests.rs').read_text())
assert len(logs)==10
for name in logs:
    fixture=(Path('src/node115-governance-codec/src')/name).read_bytes()
    marker=max(fixture.splitlines(),key=len)
    assert len(marker)>32 and marker not in data and name.encode() not in data
    assert marker in data+fixture
    print(Path(name).parent.name,len(marker),'longest row absent; seeded control detected')
PY
